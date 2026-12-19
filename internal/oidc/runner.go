// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/account"
	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// A runner credential is what lets a process register itself on the Factory and take
// one owner's jobs. Its access token is the Factory's to trust, so IAM marks it, and
// nothing a client can ask for marks it.
//
// The `runner` scope is a client's to ask for like any other, and every grant passes a
// scope it does not know through, so the scope proves nothing. It is therefore
// RESERVED: no grant yields it (forgeScoped, machineScope), and no mint signs it
// unless it is the exchange of a runner credential (Claims.runnerMisuse, checked where
// every claim set is signed). That exchange writes the `hanzo_runner` claim beside it,
// bound to the person or org the credential is for and to the credential's id, and a
// relying party accepts a runner on the claim, for its own client as `azp`.
//
// The token is the Factory's and nobody else's: it is no bearer here (verifyBearer),
// no subject_token (tokenExchangeGrant), and it is signed under the runner key, which
// no public verifier holds (runner_key.go), so a runner's credential is good for the
// runner protocol and for nothing else: not for IAM's, not for any service that checks
// a signature against the JWKS.

// runnerScope is the scope of a runner credential's access token and nothing else's.
const runnerScope = "runner"

// RunnerMarker is the `hanzo_runner` claim.
type RunnerMarker struct {
	// For is who the runner is for: the person's own subject, or the IAM org the
	// credential acts for, which is also the only entry of the token's `orgs`.
	For string `json:"for"`
	// Kind is "person" or "org".
	Kind string `json:"kind"`
	// ID is the credential the token was exchanged from, so a revoked credential is
	// traceable in every token it yielded.
	ID string `json:"id"`
}

const (
	runnerOfPerson = "person"
	runnerOfOrg    = "org"
)

// errRunnerOwner is a credential that no one may hold for the owner it names.
var errRunnerOwner = errors.New("runner: no credential for that owner")

// runnerMisuse reports claims that name the `runner` scope without the marker of the
// exchange, or carry the marker with any scope but exactly `runner`. The marker is
// written in one place, so the two are one fact and a token that states only half of
// it was not minted by the exchange.
func (c Claims) runnerMisuse() bool {
	named := slices.Contains(strings.Fields(c.Scope), runnerScope)
	if c.Runner == nil {
		return named
	}
	return !named || c.Scope != runnerScope
}

// isRunner reports whether claims are a runner credential's: the marker, or the scope
// that only the marker's exchange signs.
func (c Claims) isRunner() bool {
	return c.Runner != nil || slices.Contains(strings.Fields(c.Scope), runnerScope)
}

const (
	// envRunnerApps lists, by clientId, the applications runner credentials are issued
	// for: the Factory's own client. The list is the whole opt-in, so the application's
	// own provision document declares nothing for it. Fail closed: unset, no runner
	// credential is issued or exchanged.
	envRunnerApps = "IAM_RUNNER_APPS"
	// envRunnerIssuers lists, by clientId, the applications whose sign-in a person may
	// ask for a runner credential with: the console that shows a person their
	// credentials. A person's access token from any other client is refused. Fail
	// closed.
	envRunnerIssuers = "IAM_RUNNER_ISSUERS"
)

// runnerAllowed reports whether the application is one runner credentials are issued
// for: on IAM_RUNNER_APPS, one of the platform's (owned by a reserved signing org, not
// a tenant's registration and not one of the platform's own bearers), and may be asked
// for tokens at the public endpoint. An application that is not is refused, whoever
// asks.
func runnerAllowed(app *schema.Application) bool {
	return app != nil && app.ClientId != "" && policy.IsSigningOwner(app.Owner) && !app.Platform &&
		!publicTokenEndpointForbidden(app) && appInList(envRunnerApps, app.ClientId)
}

// runnerIssuer reports whether the application's sign-in may ask for a runner
// credential: on IAM_RUNNER_ISSUERS and one of the platform's.
func runnerIssuer(app *schema.Application) bool {
	return app != nil && policy.IsSigningOwner(app.Owner) && appInList(envRunnerIssuers, app.ClientId)
}

// runnerIdentity is the identity a runner credential acts as, narrowed to the one
// owner the marker names, or an error when the person may not have it. It is the ONE
// rule, asked when a credential is issued and again at every exchange, so a person
// who stopped administering an org stops its credential at its next exchange.
//
// No runner is a SuperAdmin's, whatever it is for: a person whose home org is a
// reserved one (owner "admin") holds no credential, for themselves or for any org,
// because a SuperAdmin's reach into an org is not membership in it. Then:
//
//   - a person's own: the marker's `for` is the person's subject, and their token
//     carries the orgs they hold less any reserved one. A person who owns or
//     administers an org the platform runs holds none: that authority is held as the
//     org's credential, for that org alone, and is never carried inside a person's
//     own token, where a job would read it beside everything else they hold;
//   - an org's: the person owns or administers that org in IAM's own tenancy
//     (policy Claims.OrgAdmin: a membership that opens the org, with a role that
//     writes). An org the platform runs (a brand, "platform", the estate's own
//     namespaces) is held the same way by the named people who own or administer it
//     there: every runner bills and acts as its own person or org, never as a shared
//     identity, and the platform's own staff are not an exception to it. Only a
//     reserved org and a brand's directory have no runner: the first is a
//     SuperAdmin's reach, which is not membership, and the second holds customers'
//     accounts and is no one's tenant. The token names that org and no other, first
//     and alone in `orgs`, which is what the relying party reads as home, and bills
//     the org's pool.
//
// Whatever the identity was acting as is dropped: an impersonation, an actor, the org
// an operator stepped into, the wallets the person proved.
func runnerIdentity(id Identity, m RunnerMarker) (Identity, error) {
	if m.ID == "" || m.For == "" || id.Id == "" || id.Type != "" || len(id.Orgs) == 0 {
		return Identity{}, fmt.Errorf("%w: a credential names its id, a person and who it is for", errRunnerOwner)
	}
	if policy.IsReservedOrg(id.Orgs[0].Org) {
		return Identity{}, fmt.Errorf("%w: no runner is a reserved org's", errRunnerOwner)
	}
	id.Act, id.Imp, id.Assumed, id.Wallets = nil, false, "", nil
	switch m.Kind {
	case runnerOfPerson:
		if m.For != id.Id {
			return Identity{}, fmt.Errorf("%w: a person's credential is for that person", errRunnerOwner)
		}
		id.Orgs = slices.DeleteFunc(slices.Clone(id.Orgs), func(o schema.OrgRef) bool { return policy.IsReservedOrg(o.Org) })
		if slices.ContainsFunc(id.Orgs, func(o schema.OrgRef) bool {
			return policy.IsPlatformOrg(o.Org) && policy.Role(o.Role).Admits(policy.Write)
		}) {
			return Identity{}, fmt.Errorf("%w: an administrator of an org the platform runs holds a runner for that org, not for themselves", errRunnerOwner)
		}
	case runnerOfOrg:
		if policy.IsReservedOrg(m.For) || policy.IsDirectory(m.For) {
			return Identity{}, fmt.Errorf("%w: that org is nobody's runner", errRunnerOwner)
		}
		held := &policy.Claims{}
		for _, o := range id.Orgs {
			held.Orgs = append(held.Orgs, policy.Membership{Org: o.Org, Role: policy.Role(o.Role)})
		}
		i := slices.IndexFunc(id.Orgs, func(o schema.OrgRef) bool { return o.Org == m.For })
		if i < 0 || !held.OrgAdmin(m.For) {
			return Identity{}, fmt.Errorf("%w: only an owner or administrator of an org has a runner for it", errRunnerOwner)
		}
		id.Orgs = []schema.OrgRef{id.Orgs[i]}
		id.Billing = account.Org(m.For).String()
	default:
		return Identity{}, fmt.Errorf("%w: a credential is for a person or an org", errRunnerOwner)
	}
	return id, nil
}

// SignRunnerToken mints the access token of a runner credential: scope exactly
// `runner`, audience and `azp` the Factory's own client, `owner` that client's org
// (which is what the Factory pins in its CLIENTS), the person as the subject, no `act`
// and no `type`, and the marker. runnerIdentity says what the person may have. The
// Signer is the runner signer (runnerSigner): the runner key signs this token and
// nothing else, and no other key signs it (signClaims).
func (s *Signer) SignRunnerToken(id Identity, app *schema.Application, m RunnerMarker, ttl time.Duration, now time.Time) (string, error) {
	if s == nil {
		return "", errors.New("jwt: nil signer")
	}
	if !runnerAllowed(app) {
		return "", fmt.Errorf("%w: the application takes no runner credential", errRunnerOwner)
	}
	id, err := runnerIdentity(id, m)
	if err != nil {
		return "", err
	}
	claims, err := s.claims(id, app.Organization, jwt.ClaimStrings{app.ClientId}, app.ClientId, runnerScope, "access-token", ttl, now)
	if err != nil {
		return "", err
	}
	claims.Runner = &m
	return s.signClaims(claims)
}
