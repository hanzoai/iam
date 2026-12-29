// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/serviceaccounts"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential is an agent registration (agent.go) that an organization's
// administrator files for the service account `<org>-runner` instead of a person
// approving it at the device page. It is the same row, the same identity_assertion and
// the same exchange; what differs is the token the exchange yields, which is the one
// the Factory accepts a runner on:
//
//	POST /v1/iam/service-accounts/runner  {"organization":"acme"}   Authorization: Bearer <the administrator's own>
//	  → {credential, expires, id, subject}   the credential is shown once; subject is the
//	    account's UUID, the `sub` of its tokens
//	POST /v1/iam/oauth/token  grant_type=jwt-bearer  assertion=<credential>
//	  → access_token (10 minutes): sub the account's UUID, azp and aud IAM_RUNNER_CLIENT,
//	    owner and `orgs` the org alone with the role admin, scope `runner`, hanzo_runner
//	    {for, kind org, id}
//
// Who may mint: the organization's OWNER (policy.Principal.OwnerOf over the owner's
// org-wide membership). The Factory pairs the runner account's subject with an organization
// by name, so whoever mints decides whose jobs the organization's runners receive, and an
// administrator is staff there, not its owner. The registration records the minter, and every
// exchange asks again whether they still own the organization.
//
// Minting again replaces the credential: the account holds the registration it was
// last filed for (its Tag), so the one before it exchanges for nothing. Deleting the
// account ends the credential, as it ends an agent.
//
// What the admin role is: the Factory reads a runner's right to act for an org off the
// role its token states. It is stated in the token and nowhere else: the account is a
// plain member, IAM resolves authority from the account, and IAM accepts a token that
// carries the marker as a bearer nowhere (verifyBearer).

const (
	envRunnerClient     = "IAM_RUNNER_CLIENT"
	defaultRunnerClient = "hanzo-git"

	// PathRunnerCredential is where an administrator mints an organization's runner
	// credential.
	PathRunnerCredential = "/v1/iam/service-accounts/runner"

	runnerAccount   = "runner" // the handle segment of the account: `<org>-runner`
	runnerScope     = "runner"
	runnerKind      = "org"
	runnerAccessTTL = 10 * time.Minute
)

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

type runnerCredentialInput struct {
	Organization string `json:"organization" url:"-"`
	body         []byte
}

// Preserve the bearer check and size limit before JSON decoding. Query
// parameters must never replace the organization supplied in the body.
func (in *runnerCredentialInput) Parse(_ string, body []byte) error {
	in.body = body
	return nil
}

type runnerCredentialOutput struct {
	Credential string `json:"credential"`
	Expires    string `json:"expires"`
	ID         string `json:"id"`
	Subject    string `json:"subject"`
}

// runnerCredentialHandler mints the credential for the organization the body names, to
// that organization's administrator presenting their own sign-in.
func runnerCredentialHandler(db orm.DB) func(*zip.Ctx, *runnerCredentialInput) error {
	return func(c *zip.Ctx, request *runnerCredentialInput) error {
		setTokenCacheHeaders(c)
		ctx, now := c.Context(), nowFunc()

		// The administrator's own sign-in: a live account (verifyBearer, so never a
		// runner's token), not one another acts through (`act`, an impersonation), and
		// not a machine.
		owner, name, acted, err := bearerAccount(ctx, db, httpx.Bearer(c))
		if IsUnanswered(err) {
			return unanswered(c)
		}
		if err != nil {
			return tokenError(c, 401, "invalid_token", "present your own access token")
		}
		caller, err := store.GetUserByName(ctx, db, owner, name)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		if acted || caller == nil || caller.Machine() {
			return tokenError(c, 403, "access_denied", "present the token of your own sign-in")
		}

		var in runnerCredentialInput
		if body := request.body; len(body) == 0 || len(body) > agentBodyLimit || json.Unmarshal(body, &in) != nil {
			return tokenError(c, 400, "invalid_request", "the body must be a JSON object naming an organization")
		}
		org := in.Organization
		handle := org + "-" + runnerAccount
		if schema.OrgName(org) != nil {
			return tokenError(c, 400, "invalid_request", "organization is not an organization name")
		}
		if _, err := schema.Username(handle); err != nil {
			return tokenError(c, 400, "invalid_request", "organization is too long to hold a runner account")
		}
		owns := false
		if runnerOrg(org) {
			if owns, err = ownsOrg(ctx, db, caller, org); err != nil {
				return tokenError(c, 500, "server_error", "")
			}
		}
		if !owns {
			return tokenError(c, 403, "access_denied", "a runner credential is minted by an owner of its organization")
		}

		app, err := runnerApp(ctx, db)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		iss, err := tokenIssuer(c)
		if app == nil || err != nil {
			return tokenError(c, 503, "temporarily_unavailable", "runner credentials are not available")
		}

		regID, e1 := newRegistrationID()
		secret, e2 := newOpaqueToken()
		userCode, e3 := newUserCode(ctx, db)
		if errors.Join(e1, e2, e3) != nil {
			return tokenError(c, 500, "server_error", "")
		}

		sa, err := serviceaccounts.Enroll(ctx, db, org, runnerAccount, regID)
		created := err == nil
		if errors.Is(err, serviceaccounts.ErrTaken) {
			sa, err = store.GetUserByName(ctx, db, org, handle)
			if err == nil && (sa == nil || sa.Type != schema.ServiceAccount || sa.IsForbidden || sa.IsDeleted) {
				return tokenError(c, 409, "invalid_request", handle+" is held by an account that is not a usable service account")
			}
		}
		if err == nil {
			sa, err = runnerSubject(ctx, db, sa)
		}
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		account := sa.Owner + "/" + sa.Name

		assertion, until, err := agentAssertionFor(ctx, db, app, regID, iss, now)
		if err != nil {
			return mintError(c, err)
		}
		row := &schema.Token{
			Owner:        app.Owner,
			Name:         agentRowPrefix + regID,
			Application:  app.Name,
			Organization: app.Organization,
			Code:         hashToken(secret), // no claim token exists: nothing redeems it
			UserCode:     userCode,
			Scope:        runnerScope,
			TokenType:    "Bearer",
			CodeIsUsed:   true,
			User:         account,
			Minter:       caller.Owner + "/" + caller.Name,
			Requested:    now.Unix(),
		}
		// No account lock: this files a service account's registration on a minter's
		// authority, no password proves it, and each use asks the account
		// (agentAccount).
		if err := store.PersistToken(ctx, db, row); err != nil {
			return mintError(c, err)
		}
		// The account holds one registration: pointing it at this one is what ends the
		// last (agentAccount), whether or not its row is then removed.
		if !created {
			if _, err := updateUser(ctx, db, sa.Owner, sa.Name, func(_ orm.DB, u *schema.User) error {
				u.Tag = regID
				return nil
			}); err != nil {
				return tokenError(c, 500, "server_error", "")
			}
			earlier, _ := orm.TypedQuery[schema.Token](db).Filter("User=", account).Filter("UserCode>", "").GetAll(ctx)
			for _, t := range earlier {
				if isAgent(t) && t.Name != row.Name {
					_ = t.DeleteCtx(ctx)
				}
			}
		}

		action := schema.ActionServiceAccountUpdate
		if created {
			action = schema.ActionServiceAccountCreate
		}
		recordRunner(c, db, action, caller.Owner+"/"+caller.Name, sa, regID, http.StatusOK)
		return c.JSON(200, runnerCredentialOutput{Credential: assertion, Expires: until.UTC().Format(time.RFC3339), ID: regID, Subject: sa.Id})
	}
}

// ownsOrg reports whether u holds the owner role of org by an org-wide membership of it:
// policy.Principal.OwnerOf, the question IAM asks before an owner is made, removed or an
// organization deleted, asked of the membership row and of nothing the account says about
// itself (its admin flag is the org's staff, not its owner). Only the org-wide row counts,
// because a grant scoped to a workspace or a project is no authority over the org. A
// SuperAdmin acts for no tenant's runner, and a machine, a forbidden or a deleted account
// owns nothing.
func ownsOrg(ctx context.Context, db orm.DB, u *schema.User, org string) (bool, error) {
	if u == nil || u.IsForbidden || u.IsDeleted || u.Machine() || u.SuperAdmin() {
		return false, nil
	}
	m, err := store.MembershipIn(ctx, db, u.Owner+"/"+u.Name, org, "", "")
	if err != nil || m == nil {
		return false, err
	}
	p := &policy.Principal{Org: u.Owner, User: u.Name, Orgs: map[string]policy.Role{org: policy.Role(m.Role)}}
	return p.OwnerOf(org), nil
}

// runnerMinterOwns is whether the account that filed registration row still owns org: the
// question every exchange asks again, so that a minter who has been demoted, removed or
// banned takes the credential with them. A row that names no minter was filed before it was
// recorded and exchanges for nothing: it is minted again.
func runnerMinterOwns(ctx context.Context, db orm.DB, row *schema.Token, org string) (bool, error) {
	owner, name := splitSub(row.Minter)
	if owner == "" || name == "" {
		return false, nil
	}
	u, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil {
		return false, err
	}
	return ownsOrg(ctx, db, u, org)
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
		if !isUUID(u.Id) {
			u.Id = uuid.NewString()
		}
		return nil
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

// isRunnerAccount reports whether sa is the account a runner credential is for:
// `<org>-runner` of an org that may hold one. An agent's account is never one, whichever
// application its registration names.
func isRunnerAccount(sa *schema.User) bool {
	return sa.Name == sa.Owner+"-"+runnerAccount && runnerOrg(sa.Owner)
}

// recordRunner files what was done to a runner credential under its organization: user
// the administrator who minted it, or the account itself when it signed in, or the minter
// whose ownership lapsed when the exchange was refused (status 403); the registration the
// credential is.
func recordRunner(c *zip.Ctx, db orm.DB, action, user string, sa *schema.User, regID string, status int) {
	store.Record(c.Context(), db, &schema.AuditLog{
		Owner:        sa.Owner,
		Organization: sa.Owner,
		User:         user,
		ClientIp:     httpx.ClientIP(c),
		Action:       action,
		Object:       sa.Name,
		Response:     regID,
		Method:       c.Method(),
		RequestUri:   c.Path(),
		StatusCode:   status,
	})
}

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
