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
// and no subject_token (tokenExchangeGrant), so a runner's credential is good for the
// runner protocol and for nothing of IAM's.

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

// runnerAllowed reports whether the application is one runner credentials are issued
// for: the Factory's own client, which declares `runner` in the `scopes:` of its
// provision document, is one of the platform's (owned by a reserved signing org, not
// a tenant's registration and not one of the platform's own bearers), and may be
// asked for tokens at the public endpoint. An application that does not is refused,
// whoever asks.
func runnerAllowed(app *schema.Application) bool {
	return app != nil && app.ClientId != "" && policy.IsSigningOwner(app.Owner) && !app.Platform &&
		!publicTokenEndpointForbidden(app) &&
		slices.ContainsFunc(app.Scopes, func(s *schema.ScopeItem) bool {
			return s != nil && strings.TrimSpace(s.Name) == runnerScope
		})
}

// runnerIdentity is the identity a runner credential acts as, narrowed to the one
// owner the marker names, or an error when the person may not have it. It is the ONE
// rule, asked when a credential is issued and again at every exchange, so a person
// who stopped administering an org stops its credential at its next exchange.
//
//   - a person's own: the marker's `for` is the person's subject, whose home org is
//     not a reserved one (no runner is a SuperAdmin's), and whose token carries the
//     orgs they hold less any reserved one;
//   - an org's: the person owns or administers that org in IAM's own tenancy
//     (policy Claims.OrgAdmin: a membership that opens the org, with a role that
//     writes), and the org is not a reserved org or a brand's directory. The token
//     names that org and no other, first and alone in `orgs`, which is what the
//     relying party reads as home, and bills the org's pool.
//
// Whatever the identity was acting as is dropped: an impersonation, an actor, the org
// an operator stepped into, the wallets the person proved.
func runnerIdentity(id Identity, m RunnerMarker) (Identity, error) {
	if m.ID == "" || m.For == "" || id.Id == "" || id.Type != "" || len(id.Orgs) == 0 {
		return Identity{}, fmt.Errorf("%w: a credential names its id, a person and who it is for", errRunnerOwner)
	}
	id.Act, id.Imp, id.Assumed, id.Wallets = nil, false, "", nil
	switch m.Kind {
	case runnerOfPerson:
		if m.For != id.Id {
			return Identity{}, fmt.Errorf("%w: a person's credential is for that person", errRunnerOwner)
		}
		if policy.IsReservedOrg(id.Orgs[0].Org) {
			return Identity{}, fmt.Errorf("%w: no runner is a reserved org's", errRunnerOwner)
		}
		id.Orgs = slices.DeleteFunc(slices.Clone(id.Orgs), func(o schema.OrgRef) bool { return policy.IsReservedOrg(o.Org) })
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
// and no `type`, and the marker. runnerIdentity says what the person may have.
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
