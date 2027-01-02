// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/serviceaccounts"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential is the identity of one CI job's runner. The host that embeds IAM
// asks for it as it starts the runner (pkg/mint Runner), for the organization the job
// bills to; it is good for that job's life and is written down nowhere. No person mints
// one, no secret store holds one and there is none to renew:
//
//	mint.Runner(ctx, db, "acme", host, 3*time.Hour) → credential
//	POST /v1/iam/oauth/token  grant_type=jwt-bearer  assertion=<credential>
//	  → access_token (10 minutes): sub the account's UUID, azp and aud IAM_RUNNER_CLIENT,
//	    owner and `orgs` the org alone with the role admin, scope `runner`, hanzo_runner
//	    {for, kind org, id}
//
// The account is `<org>-runner`, a service account every organization has the same way:
// it is filed when the first job of the org starts. IAM signs the credential for it and
// asks the account again at every exchange, so forbidding or deleting the account, or
// deleting the organization, ends its running jobs' sign-in, and forbidding it is how an
// organization's runners are turned off.
//
// What the admin role is: the Factory reads a runner's right to act for an org off the
// role its token states. It is stated in the token and nowhere else: the account is a
// plain member, IAM resolves authority from the account, and IAM accepts a token that
// carries the marker as a bearer nowhere (verifyBearer).

const (
	envRunnerClient     = "IAM_RUNNER_CLIENT"
	defaultRunnerClient = "hanzo-git"

	runnerAccount   = "runner" // the handle segment of the account: `<org>-runner`
	runnerScope     = "runner"
	runnerKind      = "org"
	runnerAccessTTL = 10 * time.Minute

	// runnerMaxLife bounds a credential whatever life is asked for: no job runs longer.
	runnerMaxLife = 6 * time.Hour
)

// ErrNoRunner is an organization that may hold no runner, or whose runner account is
// forbidden or is not a service account.
var ErrNoRunner = errors.New("the organization has no runner")

// runnerClient is the application runner credentials are issued through:
// IAM_RUNNER_CLIENT when explicitly set, defaulting to hanzo-git (Factory's
// canonical IAM client) so zero env vars are required out of the box. It still
// refuses to share the application agents register through (IAM_AGENT_CLIENT),
// which one application cannot be: an agent's exchange would be taken for a runner's.
func runnerClient() string {
	client := strings.TrimSpace(os.Getenv(envRunnerClient))
	if client == "" {
		client = defaultRunnerClient
	}
	if conf, _ := agentSettings(); conf.client == client {
		return ""
	}
	return client
}

// runnerApp is that application, or nil when there is none that may issue them: the
// platform registry owns it (policy.IsSigningOwner), it declares the jwt-bearer grant,
// and it may mint on the public token endpoint.
func runnerApp(ctx context.Context, db orm.DB) (*schema.Application, error) {
	client := runnerClient()
	if client == "" {
		return nil, nil
	}
	app, err := store.GetApplicationByClientId(ctx, db, client)
	if err != nil || app == nil || !policy.IsSigningOwner(app.Owner) ||
		!appGrants(app, grantTypeAssertion) || publicTokenEndpointForbidden(app) {
		return nil, err
	}
	return app, nil
}

// RunnerAssertion signs the credential of one job's runner for org, good for life.
//
// AUTHORIZATION IS THE CALLER'S, as MintUserToken's is: the embedding host has decided
// that the job is org's. What is asked here is what holds of the org whoever asks: it is
// a tenant that exists, and its runner account is one that may be used.
func RunnerAssertion(ctx context.Context, db orm.DB, org, host string, life time.Duration) (string, error) {
	if life <= 0 || life > runnerMaxLife {
		return "", errors.New("runner: a credential lives for its job, at most " + runnerMaxLife.String())
	}
	if schema.OrgName(org) != nil || !runnerOrg(org) {
		return "", ErrNoRunner
	}
	held, err := store.GetOrganizationByName(ctx, db, org)
	if err != nil {
		return "", err
	}
	if held == nil {
		return "", ErrNoRunner
	}
	app, err := runnerApp(ctx, db)
	if err != nil {
		return "", err
	}
	if app == nil {
		return "", errors.New("runner: no application issues runner credentials")
	}
	iss, err := resolveIssuer(host)
	if err != nil {
		return "", err
	}
	if _, err := serviceaccounts.Enroll(ctx, db, org, runnerAccount, ""); err != nil && !errors.Is(err, serviceaccounts.ErrTaken) {
		// Two first jobs of an org file one account; the one that lost reads it below.
		if sa, rerr := runnerHolder(ctx, db, org, 0); rerr != nil || sa == nil {
			return "", err
		}
	}
	now := nowFunc()
	sa, err := runnerHolder(ctx, db, org, now.Unix())
	if err != nil {
		return "", err
	}
	if sa == nil {
		return "", ErrNoRunner
	}
	id, err := newRegistrationID()
	if err != nil {
		return "", err
	}
	signer, err := signerFor(ctx, db, app, iss, origin{})
	if err != nil {
		return "", err
	}
	return signer.signTyped(agentAssertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iss,
			Subject:   id,
			Audience:  jwt.ClaimStrings{iss},
			ExpiresAt: jwt.NewNumericDate(now.Add(life)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        id,
		},
		ClientId:     app.ClientId,
		Organization: org,
	}, agentAssertionTyp)
}

// runnerHolder is org's runner account when it may hold a credential issued at since, and
// nil when it may not: no such account, one that is forbidden, deleted or no service
// account, or one that has voided what was issued to it by then.
func runnerHolder(ctx context.Context, db orm.DB, org string, since int64) (*schema.User, error) {
	if !runnerOrg(org) {
		return nil, nil
	}
	sa, err := store.GetUserByName(ctx, db, org, org+"-"+runnerAccount)
	if err != nil || sa == nil {
		return nil, err
	}
	if sa.Type != schema.ServiceAccount || sa.IsForbidden || sa.IsDeleted || (since > 0 && sa.Voids(since)) {
		return nil, nil
	}
	return sa, nil
}

// runnerGrant answers the exchange of a runner credential whose signature, issuer and life
// are verified: the organization it names is the one it was signed for.
func runnerGrant(c *zip.Ctx, db orm.DB, app *schema.Application, claims *agentAssertionClaims, iss string, now time.Time) error {
	ctx := c.Context()
	if claims.Organization == "" || claims.IssuedAt == nil {
		return tokenError(c, 400, "invalid_grant", "the credential names no organization")
	}
	held, err := store.GetOrganizationByName(ctx, db, claims.Organization)
	if err != nil {
		return tokenUnread(c, "organization", err)
	}
	if held == nil {
		return tokenError(c, 400, "invalid_grant", "the credential is no longer valid")
	}
	sa, err := runnerHolder(ctx, db, claims.Organization, claims.IssuedAt.Unix())
	if err != nil {
		return tokenUnread(c, "account", err)
	}
	if sa == nil {
		return tokenError(c, 400, "invalid_grant", "the credential is no longer valid")
	}
	access, ttl, err := runnerAccess(ctx, db, app, sa, claims.Subject, iss, originOf(c), now)
	if err != nil {
		return mintError(c, err)
	}
	recordRunner(c, db, sa, claims.Subject)
	return c.JSON(200, agentTokenResponse{AccessToken: access, TokenType: "Bearer", ExpiresIn: int(ttl.Seconds()), Scope: runnerScope})
}

// recordRunner files a runner's sign-in under its organization, naming the credential.
func recordRunner(c *zip.Ctx, db orm.DB, sa *schema.User, id string) {
	store.Record(c.Context(), db, &schema.AuditLog{
		Owner:        sa.Owner,
		Organization: sa.Owner,
		User:         sa.Owner + "/" + sa.Name,
		ClientIp:     httpx.ClientIP(c),
		Action:       schema.ActionRunnerToken,
		Object:       sa.Name,
		Response:     id,
		Method:       c.Method(),
		RequestUri:   c.Path(),
		StatusCode:   http.StatusOK,
	})
}

// runnerSubject is sa carrying the subject its tokens name: its own stable UUID, which
// the Factory binds to the account it holds for the runner, and never the
// `<org>/<org>-runner` natural key a service account is filed under (a person's subject
// is a UUID, and the Factory binds no other). An account filed before it had one is given
// it here, once, under the row's lock; every call after returns what it was given.
func runnerSubject(ctx context.Context, db orm.DB, sa *schema.User) (*schema.User, error) {
	if isUUID(sa.Id) {
		return sa, nil
	}
	return updateUser(ctx, db, sa.Owner, sa.Name, func(_ orm.DB, u *schema.User) error {
		if isUUID(u.Id) {
			return nil
		}
		// Sealed values are bound to the anchor, which the new Id changes.
		anchor := u.Anchor()
		u.Id = uuid.NewString()
		return factor.Bind(u, anchor)
	})
}

// isUUID reports whether s is spelled the way uuid.NewString spells one.
func isUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == s
}

// runnerOrg reports whether org may hold a runner: a tenant, or an org the platform runs
// under its own name, for which its own administrator mints. Never a reserved org (the
// admin org, built-in) and never a brand's directory, which is no one's tenant.
func runnerOrg(org string) bool { return !policy.IsReservedOrg(org) && !policy.IsDirectory(org) }

// runnerAccess mints the access token the exchange of registration regID yields: the
// account's user token, its `sub` the account's UUID (runnerSubject), user-shaped (the
// Factory reads a `program` token as an application's), its org the only one it names and the role there admin, scope exactly
// `runner`, and the marker. Nothing the request asked for is read. It is not recorded
// by digest, as an agent's is: it lives minutes and the Factory never introspects it.
func runnerAccess(ctx context.Context, db orm.DB, app *schema.Application, sa *schema.User, regID, iss string, at origin, now time.Time) (string, time.Duration, error) {
	sa, err := runnerSubject(ctx, db, sa)
	if err != nil {
		return "", 0, Unanswered("account", err)
	}
	signer, err := signerFor(ctx, db, app, iss, at)
	if err != nil {
		return "", 0, err
	}
	ttl := min(appTTL(app), runnerAccessTTL)
	id, err := identityOf(ctx, db, sa)
	if err != nil {
		return "", 0, err
	}
	id.Type = ""
	id.Orgs = []schema.OrgRef{{Org: sa.Owner, Role: store.RoleAdmin}}
	access, err := signer.SignRunner(id, sa.Owner, app.ClientId, app.ClientId, runnerScope,
		RunnerMark{For: sa.Owner, Kind: runnerKind, ID: regID}, ttl, now)
	return access, ttl, err
}
