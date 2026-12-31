// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The shared tail of every interactive authentication: given a user who has
// ALREADY proven who they are — by password, by wallet signature, by any future
// factor — decide what the SDK reads back. One place, so a new endpoint
// inherits the redirect/PKCE/tenant rules instead of restating them.

// Mint is the authorize passthrough an interactive login carries. Type selects
// the shape: "code" mints a PKCE-bound authorization code for the OAuth flow,
// anything else is a bare portal sign-in.
type Mint struct {
	Type                string
	RedirectUri         string
	State               string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	// Actor and Reason are set only by an impersonation (impersonate.go): the
	// SuperAdmin the code is minted for the user BY, and why. Every sign-in a
	// person performs leaves both empty.
	Actor  string
	Reason string
	// Session reports that the person was proved by an existing session cookie
	// rather than by a credential presented in this sign-in.
	Session bool
	// Since is the start of the request that proved the person (sessions.Since):
	// no code is written for an account that voided its sign-ins at or after it.
	Since int64
}

// errAttended refuses a session-answered grant through an application that
// requires an interactive credential proof (schema.Application.Attended).
var errAttended = errors.New("this application needs you to sign in again")

// ErrEmailRequired refuses a grant to an account that signs in with a wallet alone
// and holds no address a code proved. It is the same refusal whichever door asked,
// so a session cannot answer what the wallet door would not.
var ErrEmailRequired = errors.New("an email address is required: confirm one to continue")

// NeedsEmail reports whether user signs in with a wallet and holds no address a
// code proved (store.Unconfirmed). Such an account is usable only once it confirms
// one: the wallet door takes the address in the same request that proves the wallet.
func NeedsEmail(ctx context.Context, db orm.DB, user *schema.User) (bool, error) {
	return store.Unconfirmed(ctx, db, user)
}

// RefuseUnconfirmed answers ErrEmailRequired for the account userID ("owner/name")
// names when it is Unconfirmed, and nil for everyone else, including an id that
// names nobody. It is the ONE gate every door that turns a credential into access
// asks: the mint, the refresh grant, a federated sign-in and a device approval.
func RefuseUnconfirmed(ctx context.Context, db orm.DB, userID string) error {
	owner, name, ok := strings.Cut(userID, "/")
	if !ok || owner == "" || name == "" {
		return nil
	}
	u, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil {
		return Unanswered("account", err)
	}
	if need, err := NeedsEmail(ctx, db, u); err != nil {
		return Unanswered("account", err)
	} else if need {
		return ErrEmailRequired
	}
	return nil
}

// servesOrg reports whether app may mint a grant for an identity in org.
func servesOrg(app *schema.Application, org string) bool {
	if policy.IsReservedOrg(org) {
		return app != nil && org == app.Organization
	}
	return app == nil || org == app.Organization || app.ServesAnyOrg()
}

// errNotPermitted refuses a person an application does not serve.
var errNotPermitted = errors.New("the user is not permitted to sign in to this application")

// confined reports whether app may be granted anything for a principal of org: one of a
// reserved org only through an application that serves that same org.
func confined(app *schema.Application, org string) bool {
	return !policy.IsReservedOrg(org) || app != nil && org == app.Organization
}

// mayMint holds a code for userID through app, sent where p says, to the rules it is
// minted under, and answers the PKCE method it is bound to. Both mints ask it: MintFor,
// and a federated sign-in's, which writes its link with the code (federationMint).
func mayMint(ctx context.Context, db orm.DB, app *schema.Application, userID string, p Mint) (string, error) {
	org, _, _ := strings.Cut(userID, "/")
	if !confined(app, org) {
		return "", errNotPermitted
	}
	if app == nil {
		return "", errors.New("the application does not exist")
	}
	if org != app.Organization && !app.ServesAnyOrg() {
		return "", errNotPermitted
	}
	if p.RedirectUri != "" && !app.IsRedirectUriValid(p.RedirectUri) {
		return "", errors.New("invalid redirect_uri")
	}
	method := normalizeChallengeMethod(p.CodeChallenge, p.CodeChallengeMethod)
	if p.CodeChallenge != "" && method != "S256" {
		return "", errors.New("only S256 PKCE is supported")
	}
	if app.ClientSecret == "" && p.CodeChallenge == "" {
		return "", errPKCERequired
	}

	// BETA SITE GATE. The redirect has been validated above (and at authorize.go
	// before the request ever reached a login), so the host here is one the client
	// registered, not one it chose. A code to a beta site is refused BEFORE it is
	// minted or persisted unless the person is staff or the matching flag is on.
	// This is the ONE mint path, so prompt=none and interactive login share it.
	if key := betaKeyForRedirect(p.RedirectUri); key != "" {
		if err := betaAdmit(ctx, db, app, key, userID); err != nil {
			return "", err
		}
	}
	return method, nil
}

// ErrUnrecorded is a sign-in code that could not be written. Nobody holds it, so
// the sign-in may be tried again whether or not the row was made.
var ErrUnrecorded = errors.New("sign-in is temporarily unavailable; try again")

// MintFor resolves what a successful authentication returns to the SDK: the
// user id for a bare portal sign-in, or a fresh PKCE-bound authorization code
// (persisted) for the OAuth flow. userID is "<org>/<name>" — the caller's own
// verified identity, never a client-supplied value.
//
// This is the ONE mint path. Every rule below is a security invariant, so it
// lives here rather than in each endpoint:
//   - Tenant isolation: the user's org must be permitted for this application —
//     its own org, or any org through an application that serves every org
//     (schema.Application.ServesAnyOrg: it declares so AND the platform owns it).
//     Without it a user in one tenant could obtain a token naming another.
//   - Redirect binding: an exactly-registered redirect_uri (RFC 6749 §3.1.2.3);
//     the token endpoint re-checks it. A supplied-but-unregistered URI is never
//     minted against.
//   - PKCE: S256 only (never "plain"), and a public client must present a
//     challenge — no downgrade.
//   - Reserved-org confinement: a built-in/SuperAdmin principal is grantable
//     ONLY through an application that serves its own reserved org.
func MintFor(ctx context.Context, db orm.DB, app *schema.Application, userID string, p Mint) (string, error) {
	// The user's org is the owner half of its own id, set server-side at
	// authentication — never read from the request.
	org, _, _ := strings.Cut(userID, "/")

	// Reserved-org confinement, ahead of the type split so EVERY grant shape is
	// bound identically — a bare session, an authorization code, a wallet
	// sign-in, and the silent SSO grant alike. A RESERVED-org principal (a
	// SuperAdmin under "admin", a built-in service identity) may be granted only
	// through an application that itself serves that reserved org — the dedicated
	// console. Otherwise any SHARED application (whose tenant rule below accepts
	// every org by design) would mint a real SuperAdmin grant, and silent SSO
	// would mint it with no interaction at all.
	//
	// It lived in login.go, which meant it held for a typed password and for
	// nothing else. Here it holds for every endpoint, including the ones not
	// written yet.
	if !confined(app, org) {
		return "", errNotPermitted
	}
	// A wallet-only account with no proven address is granted nothing, whichever
	// door asked: the wallet door that signs it in takes the address in the same
	// request, and a session it opened earlier answers nothing until then.
	if err := RefuseUnconfirmed(ctx, db, userID); err != nil {
		return "", err
	}
	// An attended application is never answered from a session, whichever door
	// the session arrived through.
	if p.Session && app != nil && app.Attended() {
		return "", errAttended
	}

	// A bare sign-in needs no application: report the identity and stop.
	if p.Type != "code" {
		return userID, nil
	}
	method, err := mayMint(ctx, db, app, userID, p)
	if err != nil {
		return "", err
	}

	code, err := MintCode(app, userID, p.Scope, p.CodeChallenge, method, p.Resource, nowFunc())
	if err != nil {
		return "", err
	}
	// Bind the redirect_uri and nonce onto the code so the token exchange can
	// re-verify the redirect and echo the nonce into the id_token.
	code.RedirectUri = p.RedirectUri
	code.Nonce = p.Nonce
	code.Actor, code.Reason = p.Actor, p.Reason
	if err := grantRow(ctx, db, code, p.Since); errors.Is(err, errVoided) {
		return "", err
	} else if err != nil {
		slog.Error("iam: a sign-in code was not recorded", "err", err)
		return "", fmt.Errorf("%w: %w", ErrUnrecorded, err)
	}
	return code.Code, nil
}

// ResolveApp resolves the OAuth application an endpoint names: by clientId when
// present, else by name under the "admin" registry owner. Returns (nil, nil)
// when the request names no application. Shared by every interactive login so
// they all resolve the same app from the same fields.
func ResolveApp(ctx context.Context, db orm.DB, clientId, name string) (*schema.Application, error) {
	if clientId != "" {
		return store.GetApplicationByClientId(ctx, db, clientId)
	}
	if name != "" {
		return store.GetApplicationByName(ctx, db, "admin", name)
	}
	return nil, nil
}

// registered is the part of scope the application registered for, in the order
// asked and without repeats.
func registered(app *schema.Application, scope string) string {
	var out []string
	for _, s := range strings.Fields(scope) {
		for _, have := range app.Scopes {
			if have != nil && have.Name == s && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return strings.Join(out, " ")
}
