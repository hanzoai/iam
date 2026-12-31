// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"time"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// Authorization-code lifecycle over the Token entity. A code is a short-lived,
// single-use bearer of the right to mint tokens for one (app, user); PKCE binds
// it to the client instance that started the flow, and the single-use + expiry
// guards close replay.

// codeTTL bounds how long an authorization code is redeemable (RFC 6749 §4.1.2
// recommends ≤ 10 min; we use 5).
const codeTTL = 5 * time.Minute

var (
	// ErrCodeUnknown — no token row carries this code.
	ErrCodeUnknown = errors.New("oauth: authorization code not found")
	// ErrCodeUsed — the code was already redeemed (replay). Per RFC 6749 §4.1.2
	// a reused code SHOULD also revoke previously-issued tokens; the caller does
	// that when it detects this error.
	ErrCodeUsed = errors.New("oauth: authorization code already used")
	// ErrCodeExpired — the code is past its TTL.
	ErrCodeExpired = errors.New("oauth: authorization code expired")
	// ErrClientMismatch — the redeeming client_id is not the one the code was
	// minted for.
	ErrClientMismatch = errors.New("oauth: client_id does not match the authorization code")
)

// newOpaqueToken returns a 256-bit URL-safe random token (code / access token).
func newOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// MintCode builds (does not persist) a Token row representing a fresh
// authorization code bound to (app, user), the PKCE challenge, scope, and
// resource. The caller persists it via the store. now is injected for
// testability.
func MintCode(app *schema.Application, userID, scope, challenge, method, resource string, now time.Time) (*schema.Token, error) {
	code, err := newOpaqueToken()
	if err != nil {
		return nil, err
	}
	// If a challenge is present, pin the method to S256 — never store "plain".
	if challenge != "" && method != "S256" {
		return nil, ErrPKCEPlainRejected
	}
	// A client that registered itself holds the scopes it registered and no others,
	// whatever its authorize request names. Here, in the one constructor of a code
	// row, because the password mint and the federation mint both reach it.
	if app.Dynamic() {
		scope = registered(app, scope)
	}
	scope = forgeScoped(app, scope)
	// The token row is keyed by the application's OWNER (its registry owner, e.g.
	// "admin"), so (Owner, Application) is the application's natural key and the
	// token endpoint resolves the app back unambiguously. Organization records the
	// tenant the grant belongs to.
	return &schema.Token{
		Owner:               app.Owner,
		Organization:        app.Organization,
		Application:         app.Name,
		User:                userID,
		Code:                code,
		Scope:               scope,
		TokenType:           "Bearer",
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		CodeIsUsed:          false,
		CodeExpireIn:        now.Add(codeTTL).Unix(),
		Resource:            resource,
	}, nil
}

// codeProof is what whoever redeems an authorization code shows for it.
type codeProof struct{ client, secret, redirect, verifier string }

// The refusals of a proof that is not the code's, beside RedeemCode's own.
var (
	errCodeClient    = errors.New("client mismatch")
	errCodeSecret    = errors.New("client authentication failed")
	errCodeRedirect  = errors.New("redirect_uri mismatch")
	errCodeChallenge = errors.New("PKCE is required for public clients")
)

// of checks the proof against tok, a code of app's, and answers whether the client
// authenticated with its secret. It is the one check of a code, whatever the code is
// exchanged for: tokens at the token endpoint, a session at signin.
func (p codeProof) of(app *schema.Application, tok *schema.Token, now time.Time) (authed bool, err error) {
	// The presented client must be the code's client.
	if p.client != "" && subtle.ConstantTimeCompare([]byte(p.client), []byte(app.ClientId)) != 1 {
		return false, errCodeClient
	}
	// Client authentication. A client that PRESENTS a secret must present the right
	// one (constant-time). A BROWSER client presents none — it cannot hold one — and
	// the code's PKCE binding is what authenticates it: RedeemCode below verifies the
	// verifier against the challenge, the code is single-use, and it was delivered to
	// a registered redirect_uri.
	//
	// LEGACY PARITY — same bounded relaxation this file already documents for
	// passwordGrant. Registration is not per-flow here: `hanzo-chat` and `hanzo-cloud`
	// keep a secret for their BACKEND paths (chat's passport OpenID, cloud's
	// client_credentials machine auth) while their SPA is a public PKCE client. The
	// clean-room rewrite required the secret unconditionally, so every @hanzo/iam
	// login — hanzo.chat, cloud.hanzo.ai — signed in at hanzo.id, returned to
	// /auth/callback and died on `401 invalid_client`. Deleting those secrets is NOT
	// the fix (it breaks client_credentials, which requires a registered secret).
	//
	// A code with NO PKCE challenge, or an application serving a reserved org,
	// always requires the secret when one is registered: never relax client
	// authentication on reserved-org applications.
	authed = app.ClientSecret != "" && (p.secret != "" || tok.CodeChallenge == "" || policy.IsReservedOrg(app.Organization))
	if authed && !app.Proves(p.secret) {
		return false, errCodeSecret
	}
	// redirect_uri binding (RFC 6749 §4.1.3): if the code carries one, the request
	// must present the same one.
	if tok.RedirectUri != "" {
		if p.redirect == "" || subtle.ConstantTimeCompare([]byte(p.redirect), []byte(tok.RedirectUri)) != 1 {
			return false, errCodeRedirect
		}
	}
	// Core guard: replay / expiry / client / PKCE.
	if err := RedeemCode(tok, app.Name, p.verifier, now); err != nil {
		return false, err
	}
	// A public client MUST have used PKCE — never let a no-secret grant through
	// without a challenge (downgrade / code injection defense).
	if app.ClientSecret == "" && tok.CodeChallenge == "" {
		return false, errCodeChallenge
	}
	return authed, nil
}

// RedeemCode validates an authorization_code exchange against the stored token
// row and returns nil iff the code may be used. It is the single guard the
// token endpoint calls; on success the caller MUST immediately mark the row used
// (MarkUsed) inside the same transaction so a concurrent replay loses.
//
// Checks, in order (each fail-closed):
//  1. row exists (caller passes nil → ErrCodeUnknown)
//  2. not already used (replay)
//  3. not expired
//  4. client_id matches (constant-time)
//  5. PKCE: verifier derives the stored challenge (S256; plain refused; a public
//     client that stored a challenge must present a verifier)
func RedeemCode(tok *schema.Token, clientAppName, verifier string, now time.Time) error {
	if tok == nil {
		return ErrCodeUnknown
	}
	if tok.CodeIsUsed {
		return ErrCodeUsed
	}
	if tok.CodeExpireIn != 0 && now.Unix() > tok.CodeExpireIn {
		return ErrCodeExpired
	}
	if subtle.ConstantTimeCompare([]byte(tok.Application), []byte(clientAppName)) != 1 {
		return ErrClientMismatch
	}
	return VerifyPKCE(verifier, tok.CodeChallenge, tok.CodeChallengeMethod)
}

// IssueAccessToken fills the row with a freshly-minted access token + expiry and
// marks the code used — the atomic success step after RedeemCode. now injected
// for tests. ttlSeconds is the access-token lifetime.
func IssueAccessToken(tok *schema.Token, ttlSeconds int, now time.Time) error {
	at, err := newOpaqueToken()
	if err != nil {
		return err
	}
	tok.AccessToken = at
	tok.ExpiresIn = ttlSeconds
	tok.CodeIsUsed = true // one-shot: any subsequent RedeemCode → ErrCodeUsed
	return nil
}
