// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hanzo.ai/account"
	policy "hanzo.ai/authz"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The token endpoint: POST /v1/iam/oauth/token. It dispatches the three grant
// types iam issues — authorization_code (PKCE-verified, single-use code →
// access JWT + id_token when openid + rotating refresh), refresh_token
// (rotation with reuse detection, refresh.go), and client_credentials
// (machine-to-machine, no user, no refresh). Every response carries no-store
// caching; every error follows the RFC 6749 §5.2 taxonomy (invalid_client → 401,
// with a Basic challenge when the client used Basic; everything else → 400).
// Implicit is permanently absent.

// nowFunc is indirected so tests can pin time. Production uses time.Now.
var nowFunc = time.Now

// tokenResponse is the RFC 6749 §5.1 / OIDC success body.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IdToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
}

// routeToken registers the token endpoint at its canonical path PathToken
// (/v1/iam/oauth/token — discovery's `token_endpoint`) and at PathRefreshToken,
// where signed-in clients send their refresh.
//
// Both are ONE handler value: it dispatches on grant_type, which travels in the
// body every caller already sends, so the second address is a spelling of the same
// endpoint rather than a separate grant. Discovery advertises only PathToken, and
// when the last caller moves off the refresh spelling the second half is deleted
// with nothing else changing.
func routeToken(r *zip.Group, db orm.DB) {
	r.Raw(http.MethodPost, PathToken, tokenHandler(db))
	r.Raw(http.MethodPost, PathRefreshToken, tokenHandler(db))
}

// param reads an OAuth REQUEST parameter from either half of the request: the
// query, then the form body (application/x-www-form-urlencoded — what NextAuth
// and most clients send).
//
// A request parameter ONLY. A CREDENTIAL is read by [formOnly], because fasthttp's
// FormValue is itself query-first (defaultFormValue peeks QueryArgs before
// PostArgs), so "the form body" reached through it is not a place a URL cannot
// reach — which made the two lines here one line wearing two hats.
func param(c *zip.Ctx, key string) string {
	if v := c.Query(key); v != "" {
		return v
	}
	return c.Fiber().FormValue(key)
}

// formOnly reads a parameter from the POST BODY and nowhere else — not the query,
// which is what FormValue would also read.
//
// RFC 6749 3.2 fixes the token endpoint's encoding at
// application/x-www-form-urlencoded, so the body is exactly one place and this is
// exactly how to read it. Multipart is not a form the endpoint accepts, so it is
// not one this looks in.
func formOnly(c *zip.Ctx, key string) string {
	return string(c.Fiber().Request().PostArgs().Peek(key))
}

// tokenError writes the RFC 6749 §5.2 error body with the right status.
func tokenError(c *zip.Ctx, status int, code, desc string) error {
	body := map[string]string{"error": code}
	if desc != "" {
		body["error_description"] = desc
	}
	return c.JSON(status, body)
}

// tokenUnavailable answers a grant the store could not decide: 503, to be tried
// again with the same credential.
func tokenUnavailable(c *zip.Ctx) error {
	c.SetHeader("Retry-After", RetryAfter)
	return tokenError(c, 503, "temporarily_unavailable", "the grant could not be checked; try again")
}

// tokenUnread answers for a read that failed with err, logged under read. A row
// that answered, if not usably, is a server_error.
func tokenUnread(c *zip.Ctx, read string, err error) error {
	if IsUnanswered(Unanswered(read, err)) {
		return tokenUnavailable(c)
	}
	return tokenError(c, 500, "server_error", "")
}

// tokenErrorClient answers a client-authentication failure: 401 invalid_client.
// The Basic challenge is sent only to a client that authenticated with HTTP
// Basic, the scheme it names (RFC 6749 §5.2). A client that sent its id in the
// body, or a Bearer token in Authorization, did not use Basic, and a browser
// answers a Basic challenge by prompting its user for a password.
func tokenErrorClient(c *zip.Ctx, desc string) error {
	if basicAttempted(c) {
		c.SetHeader("WWW-Authenticate", `Basic realm="OAuth2"`)
	}
	return tokenError(c, 401, "invalid_client", desc)
}

// basicAttempted reports whether the request carries HTTP Basic credentials in
// Authorization, well-formed or not.
func basicAttempted(c *zip.Ctx) bool {
	scheme, _, _ := strings.Cut(strings.TrimSpace(c.Header("Authorization")), " ")
	return strings.EqualFold(scheme, "Basic")
}

// setTokenCacheHeaders forbids caching of any token response (RFC 6749 §5.1).
func setTokenCacheHeaders(c *zip.Ctx) {
	c.SetHeader("Cache-Control", "no-store")
	c.SetHeader("Pragma", "no-cache")
}

// tokenHandler exchanges what your application is holding for the tokens it
// needs — the one-time code from a finished sign-in, a refresh token, or your
// own client credentials when the caller is a program rather than a person.
//
// A refresh returns a NEW refresh token and retires the one you sent. If a
// retired one is ever presented again the whole chain is revoked, on the
// assumption that a token which came back from the dead was copied — so a stolen
// refresh token buys an attacker one use and costs them the session.
//
// Send lifetime, in seconds, for something shorter than your application's own
// lifetimes. With a one-time code it ends the whole sign-in then, renewals
// included. With a refresh token or client credentials it shortens the one access
// token you get back. It never lengthens anything.
//
// Responses are never cached, by any hop.
func tokenHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		setTokenCacheHeaders(c)
		switch param(c, "grant_type") {
		case "authorization_code":
			return authorizationCodeGrant(c, db)
		case "refresh_token":
			return refreshTokenGrant(c, db)
		case "client_credentials":
			return clientCredentialsGrant(c, db)
		case "password":
			return passwordGrant(c, db)
		case grantTypeTokenExchange:
			return tokenExchangeGrant(c, db)
		case grantTypeAssertion:
			// Two issuers of a jwt-bearer assertion: IAM itself, for an agent it
			// registered (agent.go), and a cluster or CI that vouches for a workload.
			// The assertion says which; anything that is not IAM's own agent
			// assertion is the workload grant's, exactly as before.
			if agentAssertion(c) {
				return agentAssertionGrant(c, db)
			}
			return workloadGrant(c, db)
		case deviceGrant:
			return deviceCodeGrant(c, db)
		case agentClaimGrant:
			return agentClaim(c, db)
		case "":
			return tokenError(c, 400, "invalid_request", "grant_type is required")
		default:
			return tokenError(c, 400, "unsupported_grant_type", "unsupported grant_type")
		}
	}
}

// authorizationCodeGrant redeems a single-use, PKCE-bound authorization code for
// an access token (+ id_token when openid + rotating refresh).
func authorizationCodeGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	code := param(c, "code")
	if code == "" {
		return tokenError(c, 400, "invalid_request", "code is required")
	}
	clientID, clientSecret := clientAuth(c)
	verifier := param(c, "code_verifier")
	redirectURI := param(c, "redirect_uri")

	tok, err := store.GetTokenByCode(ctx, db, code)
	if err != nil {
		return tokenUnread(c, "authorization code", err)
	}
	app, err := resolveTokenApp(ctx, db, tok)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	// Unknown code, an app that vanished, or a row that is a DEVICE authorization or
	// an agent registration rather than an authorization code — one opaque answer, no
	// oracle. The kind check is load-bearing: neither carries a PKCE challenge or a
	// redirect_uri, so redeeming one here would mint on a grant no human approved.
	if app == nil || asksPerson(tok) {
		return tokenError(c, 400, "invalid_grant", "invalid authorization code")
	}
	// Every answer to an impersonation code is a row, whichever check gives it.
	if tok.Actor != "" {
		defer impersonationTrail(c, tok, app).answered(ctx, db, c)
	}

	// The presented client must be the code's client.
	if clientID != "" && subtle.ConstantTimeCompare([]byte(clientID), []byte(app.ClientId)) != 1 {
		return tokenError(c, 400, "invalid_grant", "client mismatch")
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
	clientAuthed := app.ClientSecret != "" && (clientSecret != "" || tok.CodeChallenge == "" || policy.IsReservedOrg(app.Organization))
	if clientAuthed && !app.Proves(clientSecret) {
		return tokenErrorClient(c, "client authentication failed")
	}
	// redirect_uri binding (RFC 6749 §4.1.3): if the code carries one, the token
	// request must present the same one.
	if tok.RedirectUri != "" {
		if redirectURI == "" || subtle.ConstantTimeCompare([]byte(redirectURI), []byte(tok.RedirectUri)) != 1 {
			return tokenError(c, 400, "invalid_grant", "redirect_uri mismatch")
		}
	}
	// Core guard: replay / expiry / client / PKCE.
	if err := RedeemCode(tok, app.Name, verifier, now); err != nil {
		return redeemErrToResponse(c, err)
	}
	// A public client MUST have used PKCE — never let a no-secret grant through
	// without a challenge (downgrade / code injection defense).
	if app.ClientSecret == "" && tok.CodeChallenge == "" {
		return tokenError(c, 400, "invalid_grant", "PKCE is required for public clients")
	}

	// One-shot, atomically in one transaction: lock and re-read the code row,
	// burn it, mint the grant's tokens (including any fail-closed SuperAdmin
	// audit row), and update the row. Racing redemptions mint at most once, and
	// a failed audit rolls back without spending an ordinary code.
	//
	// PublicGrant carries the relaxation above FORWARD: refresh must be decided
	// on how this grant was authenticated, not on whether the registration
	// happens to hold a secret, or the client that just exchanged a code without
	// one is refused the moment it tries to refresh.
	storageID := tok.Key().Encode()
	var resp tokenResponse
	entered := false
	err = db.RunInTransactionWith(ctx, nil, func(tx orm.DB) error {
		entered = true
		fresh, err := orm.GetForUpdate[schema.Token](tx, storageID)
		if orm.IsNotFound(err) {
			return ErrCodeUsed
		}
		if err != nil {
			return Unanswered("authorization code", err)
		}
		if fresh.CodeIsUsed {
			return ErrCodeUsed
		}
		if fresh.CodeExpireIn != 0 && now.Unix() > fresh.CodeExpireIn {
			return ErrCodeExpired
		}
		if err := holdAccount(ctx, tx, fresh.User, fresh.Issued()); err != nil {
			return err
		}
		fresh.CodeIsUsed, fresh.PublicGrant = true, !clientAuthed
		fresh.EndsAt = endsAt(c, now)
		r, err := issueTokens(ctx, tx, c, app, fresh, newFamilyID(fresh), now)
		if err != nil {
			return err
		}
		if err := fresh.UpdateCtx(ctx); err != nil {
			return err
		}
		resp = r
		return nil
	})
	if errors.Is(err, ErrCodeUsed) || errors.Is(err, ErrCodeExpired) {
		return redeemErrToResponse(c, err)
	}
	if errors.Is(err, errVoided) {
		return tokenError(c, 400, "invalid_grant", "invalid authorization code")
	}
	if err != nil {
		if !entered {
			return tokenUnread(c, "authorization code", err)
		}
		if tok.Actor != "" && !IsUnanswered(err) && !httpx.Unconfirmed(err) && !httpx.Untried(err) {
			// A refused impersonation code is spent, not parked until the rule
			// happens to admit it again.
			tok.CodeIsUsed = true
			// Spends the code and grants nothing, so it holds no account.
			_ = store.SaveToken(ctx, db, tok)
		}
		return mintError(c, err)
	}
	return c.JSON(200, resp)
}

// impersonationTrail is the audit row for the token step of an impersonation
// grant, read off the code row that carries it.
func impersonationTrail(c *zip.Ctx, tok *schema.Token, app *schema.Application) trail {
	org, _ := splitSub(tok.User)
	return trail{
		actor:  tok.Actor,
		target: tok.User,
		reason: tok.Reason,
		client: app.ClientId,
		ip:     httpx.ClientIP(c),
		method: c.Method(),
		uri:    PathToken,
		org:    org,
		ttl:    lifetime(app),
	}
}

// clientCredentialsGrant issues a machine-to-machine access token. The subject
// is the application itself; there is no end user, no id_token, and no refresh
// token (RFC 6749 §4.4 + OIDC — an id_token requires an authenticated user).
func clientCredentialsGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	clientID, clientSecret := clientAuth(c)
	if clientID == "" {
		return tokenErrorClient(c, "client authentication required")
	}
	app, err := store.GetApplicationByClientId(ctx, db, clientID)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	// A public client (no secret) can never use client_credentials.
	if app == nil || app.ClientSecret == "" || !app.Proves(clientSecret) {
		return tokenErrorClient(c, "client authentication failed")
	}
	if publicTokenEndpointForbidden(app) {
		return tokenErrorClient(c, "client is not permitted on this endpoint")
	}
	// The grant must be DECLARED (RFC 6749 §5.2 unauthorized_client). A secret
	// says the client is confidential, not that it is a machine: a server-side
	// web app holds one for its code exchange, and without this that secret alone
	// minted a token whose principal is the application. Checked after client
	// authentication, so a wrong secret answers invalid_client whatever the app
	// declares.
	if !appGrants(app, "client_credentials") {
		return tokenError(c, 400, "unauthorized_client", "the application does not permit the client_credentials grant")
	}

	iss, err := tokenIssuer(c)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	scope, err := machineScope(app, param(c, "scope"))
	if err != nil {
		return tokenError(c, 400, "invalid_scope", err.Error())
	}
	resp, err := machineToken(ctx, db, c, app, iss, scope, resourceOf(c), "cc", now)
	if err != nil {
		return mintError(c, err)
	}
	return c.JSON(200, resp)
}

// machineToken mints the credential a MACHINE holds: the token the
// client_credentials grant answers with, and the token a workload's cluster
// assertion answers with (workload.go). The application ITSELF is the principal —
// no user, no id_token, no refresh token (RFC 6749 §4.4 + OIDC: an id_token
// requires an authenticated user).
//
// ONE function, because the two grants differ only in how the caller PROVED it is
// that application — a registered secret, or the ServiceAccount token its cluster
// minted for it. What the application then holds must not depend on which proof it
// brought, and a second copy of this is exactly how the two would come to disagree.
//
// mark names the grant in the token row, which is the only place the proof
// survives: `cc` for a secret, `wl` for a cluster assertion. Reading it is how an
// operator finds the services still holding a secret.
func machineToken(ctx context.Context, db orm.DB, c *zip.Ctx, app *schema.Application, issuer, scope, resource, mark string, now time.Time) (tokenResponse, error) {
	return machineTokenWithTTL(ctx, db, c, app, issuer, scope, resource, mark, appTTL(app), now)
}

func machineTokenWithTTL(ctx context.Context, db orm.DB, c *zip.Ctx, app *schema.Application, issuer, scope, resource, mark string, ttl time.Duration, now time.Time) (tokenResponse, error) {
	m, err := readMachine(ctx, db, c, app, issuer)
	if err != nil {
		return tokenResponse{}, err
	}
	return m.token(ctx, db, app, scope, resource, mark, shorter(c, ttl), now)
}

// machine is what minting an application's own token reads from the store.
type machine struct {
	signer *Signer
	orgs   []schema.OrgRef
}

// readMachine makes those reads and writes nothing, so a caller that spends
// something can make them first.
func readMachine(ctx context.Context, db orm.DB, c *zip.Ctx, app *schema.Application, issuer string) (*machine, error) {
	signer, err := signerFor(ctx, db, app, issuer, originOf(c))
	if err != nil {
		return nil, err
	}
	// A machine token's principal is the APP, so its username is the app name — the
	// `<name>` half of the same `<owner>/<name>` shape a user token carries, which
	// is what lets a resource server read `owner`/`name` without first asking which
	// kind of token it holds. No display name means no display claim.
	//
	// Its `orgs` are the memberships an org granted the application and nothing
	// else: no implied home org, not even the one the application serves. An app
	// granted nothing omits the claim, so an app token never carries a tenancy it
	// did not earn.
	//
	// The class is resolved on the GRANT, for the same reason the billing account
	// is: the token endpoint is the only place that knows there was no person
	// present. Said in the token, a consumer reads a fact; left unsaid, it guesses —
	// and the guess available to it reports every shared app's machine as a person.
	orgs, err := granted(ctx, db, app.GetId())
	if err != nil {
		return nil, err
	}
	return &machine{signer: signer, orgs: orgs}, nil
}

// token signs and records the application's token.
func (m *machine) token(ctx context.Context, db orm.DB, app *schema.Application, scope, resource, mark string, ttl time.Duration, now time.Time) (tokenResponse, error) {
	if ttl <= 0 {
		ttl = appTTL(app)
	}
	sub := app.GetId() // <appOwner>/<appName>, per v1
	access, err := m.signer.Sign(app, Identity{
		Id:      sub,
		Name:    app.Name,
		Billing: machineBillingAccount(app.Organization),
		Type:    schema.Program,
		Orgs:    m.orgs,
	}, scope, resource, ttl, now)
	if err != nil {
		return tokenResponse{}, err
	}
	row := &schema.Token{
		Owner:           app.Owner,
		Application:     app.Name,
		Organization:    app.Organization,
		User:            sub,
		Scope:           scope,
		TokenType:       "Bearer",
		ExpiresIn:       int(ttl.Seconds()),
		AccessTokenHash: hashToken(access),
	}
	row.Name = mark + "-" + hashToken(access)[:32]
	// An application's own token holds no account: no password proves it, and a
	// machine client mints one every few seconds.
	if err := store.PersistToken(ctx, db, row); err != nil {
		return tokenResponse{}, err
	}
	return tokenResponse{
		AccessToken: access,
		TokenType:   "Bearer",
		ExpiresIn:   int(ttl.Seconds()),
		Scope:       scope,
	}, nil
}

// granted is the tenancy a machine holds: its explicit membership rows, less any
// reserved system org. A public mint never carries one of those, for the reason
// publicTokenEndpointForbidden refuses an application that serves one.
func granted(ctx context.Context, db orm.DB, sub string) ([]schema.OrgRef, error) {
	rows, err := store.MembershipsByUser(ctx, db, sub)
	if err != nil {
		return nil, Unanswered("memberships", err)
	}
	kept := rows[:0]
	for _, m := range rows {
		if m != nil && !policy.IsReservedOrg(m.Org) {
			kept = append(kept, m)
		}
	}
	return schema.OrgRefsFromMemberships(kept), nil
}

// resourceOf is the resource server a token is FOR (RFC 8707) as this endpoint
// reads it: `resource` wins, then `audience`. ONE reading, because three grants
// ask the same question and a fourth spelling of it is a fourth answer.
//
// A credential is spent against something, and a token that can only ever name
// its minter forces every resource server either to accept tokens minted for
// somebody else or to be handed a second credential of its own. The boundary is
// the caller's proof of identity, not this parameter: a caller that authenticated
// may say what the token is for, `azp` records who minted it, and the resource
// server still decides what to honour.
func resourceOf(c *zip.Ctx) string {
	if r := param(c, "resource"); r != "" {
		return r
	}
	return param(c, "audience")
}

// passwordGrant issues tokens for a Resource Owner Password Credentials request
// (RFC 6749 §4.3) — the durable first-party console session (session.ts posts
// grant_type=password with username/password).
//
// CONFIDENTIAL CLIENTS ONLY. A client that stores no secret cannot complete this
// grant, because the stored secret is the only thing that authenticates the CALLER
// here — unlike the code and device grants, ROPC has neither a PKCE challenge nor a
// human approval step to stand in for it. Without that rule the endpoint takes a
// username and password from anyone who knows a public client_id.
//
// This REPLACES an earlier legacy-parity relaxation that let a public client
// complete the grant so console/chat logins would not 401 `invalid_client` during
// the legacy→clean-room cutover. That relaxation was dormant — every live Hanzo
// registration is confidential and takes the secret path — and it became actively
// dangerous the moment a client had to go public for an unrelated reason:
// `hanzo-cli` needs no stored secret to run the device grant, and under the old
// rule that flip alone would have opened unauthenticated ROPC. Registration shape
// must not be able to open a credential surface.
//
//   - A CONFIDENTIAL client (one that registered a secret) is UNCHANGED: it MUST
//     present that secret, verified constant-time — a supplied-but-wrong
//     secret is still 401.
//   - A PUBLIC client is refused outright, and signs its human in with the device
//     grant (RFC 8628) or the PKCE code flow instead.
//
// Every OTHER control is untouched: publicTokenEndpointForbidden still bars internal
// (<org>-iam) and reserved-org (admin/built-in/app) apps from this endpoint; the app
// must have password login enabled; the password is verified through the SAME
// algorithm-aware, per-row path the login form uses (argon2id for every live v1 row,
// bcrypt for new rows); unknown-user and bad-password return one generic failure (no
// enumeration oracle); a forbidden/deleted user is denied.
func passwordGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	clientID, clientSecret := clientAuth(c)
	if clientID == "" {
		return tokenErrorClient(c, "client authentication required")
	}
	app, err := store.GetApplicationByClientId(ctx, db, clientID)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	if app == nil {
		return tokenErrorClient(c, "client authentication failed")
	}
	// A confidential client (one that registered a secret) must present it.
	if !app.Proves(clientSecret) {
		return tokenErrorClient(c, "client authentication failed")
	}
	// ROPC requires a CONFIDENTIAL client, and this is the check that makes that
	// structural rather than a property of whichever clients happen to exist.
	//
	// A public client stores no secret — that absence is the whole definition
	// (bootstrap.resolveSecret) — so without this the endpoint would accept a
	// username and password from anyone who knows a public client_id. That is an
	// unauthenticated credential-stuffing oracle against every user in the tenant
	// and an account-lockout lever against any named one; the registered secret
	// was the ONLY thing that ever gated it. OAuth 2.1 drops the grant entirely
	// for this reason.
	//
	// It is not hypothetical: `hanzo-cli` had to become public so a CLI could run
	// the device grant at all (a stored secret it cannot present is `invalid_client`
	// at /v1/iam/oauth/device), and the same flip silently made ROPC reachable
	// without a credential. Registration shape must not be able to open this
	// surface, so the rule lives HERE and not in a provision document.
	//
	// A public client signs a human in with the device grant (RFC 8628) or the
	// PKCE code flow, both of which authenticate the USER rather than trusting the
	// caller with their password.
	if app.ClientSecret == "" {
		return tokenErrorClient(c, "the password grant requires a confidential client")
	}
	if publicTokenEndpointForbidden(app) {
		return tokenErrorClient(c, "client is not permitted on this endpoint")
	}
	if !app.IsPasswordEnabled() {
		return tokenError(c, 400, "unauthorized_client", "password grant is not enabled for this client")
	}

	// The username and the password are CREDENTIALS, read from the POST body alone —
	// never the query, where a URL carries them into the access log, every proxy, and
	// the browser's history. RFC 6749 §4.3.2 posts both in the form body. The org is
	// an addressing parameter and keeps its query fallback, like the MFA proof's
	// addressing half.
	username, password := formOnly(c, "username"), formOnly(c, "password")
	if username == "" || password == "" {
		return tokenError(c, 400, "invalid_request", "username and password are required")
	}
	// Org scope: an explicit `organization` wins; otherwise the client's own org
	// (a same-org first-party login — the console's default).
	org := param(c, "organization")
	if org == "" {
		org = app.Organization
	}
	// Cross-tenant gate — the SAME guard mint.go, login.go, signup.go and
	// federation.go enforce, which passwordGrant alone was missing (F-D2): the login
	// org must be one this client may serve (its own org, a shared app, or an app
	// that lets users pick), and NEVER a reserved system org (admin/built-in/app).
	// Without it a public zoo-console posting organization=admin resolved
	// admin/<super> and minted a real SuperAdmin token on the correct password.
	// Checked BEFORE the user lookup, with the SAME opaque failure as a bad
	// credential, so it is no org/user existence oracle.
	if policy.IsReservedOrg(org) ||
		(org != app.Organization && !app.ServesAnyOrg()) {
		return tokenError(c, 400, "invalid_grant", "the username or password is incorrect")
	}

	user, err := resolveLoginUser(ctx, db, org, username, false)
	if err != nil {
		return tokenUnread(c, "account", err)
	}
	// The organization says how its passwords are stored: without it a right password
	// would be counted as a wrong one.
	signinOrg, err := store.GetOrganizationByName(ctx, db, org)
	if err = Unanswered("organization", err); IsUnanswered(err) {
		return tokenUnread(c, "organization", err)
	}
	orgPasswordType := ""
	if signinOrg != nil {
		orgPasswordType = signinOrg.PasswordType
	}
	// Credential verify through the ONE lockout-enforcing choke point (F-D1) —
	// users.Authenticate: a run of wrong passwords locks the account, so the public ROPC
	// endpoint is not an online brute-force oracle. The lockout refusal is distinct from
	// a bad credential but still reveals nothing about correctness.
	ok, locked, err := users.Authenticate(ctx, db, user, password, orgPasswordType, now)
	if err != nil {
		return tokenUnread(c, "account", err)
	}
	if locked {
		return tokenError(c, 400, "invalid_grant", "too many failed attempts; the account is temporarily locked")
	}
	if !ok {
		return tokenError(c, 400, "invalid_grant", "the username or password is incorrect")
	}
	if user.IsForbidden || user.IsDeleted {
		return tokenError(c, 400, "invalid_grant", "the user is forbidden")
	}
	// A machine holds no password grant: it signs in as an application or
	// presents its key (afterFirstFactor says the same of the form).
	if user.Machine() {
		return tokenError(c, 400, "invalid_grant", "the username or password is incorrect")
	}
	// ROPC cannot perform a second-factor challenge or enrollment ceremony.
	// Refuse any account with MFA enabled or subject to mandatory 2FA so the
	// password grant can never bypass 2FA.
	userOrg, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err != nil {
		return tokenUnread(c, "organization", err)
	}
	if factor.Enabled(user) || factor.Mandatory(userOrg, user) {
		return tokenError(c, 400, "invalid_grant", "two-factor authentication is required; sign in interactively")
	}
	if user.NeedUpdatePassword {
		return tokenError(c, 400, "invalid_grant", "password update is required before signing in")
	}
	// A wallet account with no address a code proved is granted nothing, whichever
	// door asks: this one is asked last, after the password, so it says nothing to a
	// caller who does not hold it.
	if err := RefuseUnconfirmed(ctx, db, user.Owner+"/"+user.Name); err != nil {
		return mintError(c, err)
	}

	// Build a fresh grant row (owner/name upfront so newFamilyID has a stable id),
	// then mint through the ONE shared token path (access + id_token on openid +
	// rotating refresh) so the password grant's token shape never drifts.
	name, err := newOpaqueToken()
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	// The row is keyed by the application's owner, as a code's is (MintCode):
	// (Owner, Application) is the application's natural key, which refresh and
	// introspection resolve it back by, and Organization is the tenant the
	// application serves. The person is User; their own org names no application.
	row := &schema.Token{
		Owner:        app.Owner,
		Name:         "pwd-" + name[:32],
		Application:  app.Name,
		Organization: app.Organization,
		User:         user.Owner + "/" + user.Name,
		Scope:        forgeScoped(app, param(c, "scope")),
		EndsAt:       endsAt(c, now),
	}
	var resp tokenResponse
	since := sessions.Since(c.Fiber())
	if err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		if err := holdAccount(ctx, tx, row.User, since); err != nil {
			return err
		}
		var err error
		if resp, err = issueTokens(ctx, tx, c, app, row, newFamilyID(row), now); err != nil {
			return err
		}
		return store.PersistToken(ctx, tx, row)
	}); err != nil {
		return mintError(c, err)
	}
	return c.JSON(200, resp)
}

// issueTokens mints the grant's tokens onto row: a signed access JWT, an
// id_token when the openid scope is present (echoing the stored nonce), and a
// rotating opaque refresh token joined to `family`. row already carries the
// grant identity (Owner/Application/User/Scope/Nonce). It is the single path
// both the code grant and refresh rotation mint through, so the token shape can
// never drift between them.
func issueTokens(ctx context.Context, db orm.DB, c *zip.Ctx, app *schema.Application, row *schema.Token, family string, now time.Time) (tokenResponse, error) {
	g, err := readMintable(ctx, db, c, app, row)
	if err != nil {
		return tokenResponse{}, err
	}
	return g.issue(app, row, family, now)
}

// mintable is what minting a row's tokens reads from the store.
type mintable struct {
	signer *Signer
	id     Identity
	ttl    time.Duration
}

// readMintable makes every read issuing row's tokens needs, and writes nothing, so a
// caller that spends something can make them first.
func readMintable(ctx context.Context, db orm.DB, c *zip.Ctx, app *schema.Application, row *schema.Token) (*mintable, error) {
	// A reserved-org subject is confined to applications of its own reserved org:
	// no code, refresh, device, or password grant for a tenant application may
	// mint tokens carrying a reserved-org principal.
	if owner, _ := splitSub(row.User); policy.IsReservedOrg(owner) && owner != app.Organization {
		return nil, errReservedConfined
	}
	ttl := appTTL(app)
	iss, err := tokenIssuer(c)
	if err != nil {
		return nil, err
	}
	signer, err := signerFor(ctx, db, app, iss, originOf(c))
	if err != nil {
		return nil, err
	}
	id, err := userClaims(ctx, db, row.User)
	if err != nil {
		return nil, err
	}
	// An impersonation grant (row.Actor): the operator rides in `act` beside
	// `imp`, the lifetime is capped, and nothing renews it. Decided here, on the
	// one path every grant mints through, so no grant can hand one a refresh token.
	if row.Actor != "" {
		if id.Act, err = actorOf(ctx, db, row, app); err != nil {
			return nil, err
		}
		id.Imp, ttl = true, lifetime(app)
	}

	return &mintable{signer: signer, id: id, ttl: shorter(c, ttl)}, nil
}

// issue signs the tokens onto row from what was read.
func (g *mintable) issue(app *schema.Application, row *schema.Token, family string, now time.Time) (tokenResponse, error) {
	signer, id, ttl := g.signer, g.id, g.ttl
	renewable := refreshTTL(app)
	if row.EndsAt != 0 {
		left := time.Duration(row.EndsAt-now.Unix()) * time.Second
		ttl, renewable = min(ttl, left), min(renewable, left)
	}
	// A device grant never carries reserved-org memberships (nor their groups).
	if row.Device {
		id.Orgs = unreserved(id.Orgs)
	}

	access, err := signer.Sign(app, id, row.Scope, "", ttl, now)
	if err != nil {
		return tokenResponse{}, err
	}

	// Persist only the SHA-256 hashes, never the reusable plaintext tokens: a
	// database dump then exposes no usable bearer or refresh credential. Lookups
	// (userinfo, refresh) go through the hash siblings.
	row.AccessToken = ""
	row.AccessTokenHash = hashToken(access)
	row.RefreshToken = ""
	row.ExpiresIn = int(ttl.Seconds())
	row.TokenType = "Bearer"

	resp := tokenResponse{
		AccessToken: access,
		TokenType:   "Bearer",
		ExpiresIn:   int(ttl.Seconds()),
		Scope:       row.Scope,
	}
	if !id.Imp {
		refresh, err := newOpaqueToken()
		if err != nil {
			return tokenResponse{}, err
		}
		row.RefreshTokenHash = hashToken(refresh)
		row.RefreshFamily = family
		row.RefreshConsumed = false
		row.RefreshExpireIn = now.Add(renewable).Unix()
		resp.RefreshToken = refresh
	}
	if hasScope(row.Scope, "openid") {
		idt, err := signer.SignID(app, id, row.Scope, row.Nonce, ttl, now)
		if err != nil {
			return tokenResponse{}, err
		}
		resp.IdToken = idt
	}
	return resp, nil
}

// clientAuth extracts client credentials, preferring client_secret_post (the form
// body) and falling back to client_secret_basic (Authorization: Basic) — the two
// methods the discovery document advertises, and the only two RFC 6749 defines.
//
// The ID is an identifier and reads like any other request parameter. THE SECRET
// DOES NOT READ THE QUERY. RFC 6749 2.3.1 says a client "MUST NOT" put its
// credentials in the URI query and a server "MUST NOT" accept them there, for the
// reason a URL is written down — the access log, the proxy log, the browser's
// history — and a client_secret is good until somebody rotates it, which for a
// credential nobody knows leaked is never. param read the query FIRST, so a
// client_secret in a URL was not merely accepted, it beat the body.
func clientAuth(c *zip.Ctx) (id, secret string) {
	id, secret = param(c, "client_id"), formOnly(c, "client_secret")
	if id != "" {
		return id, secret
	}
	if bid, bsecret, ok := parseBasicAuth(c.Header("Authorization")); ok {
		return bid, bsecret
	}
	return id, secret
}

// parseBasicAuth decodes an HTTP Basic client-authentication header. Per RFC
// 6749 §2.3.1 the id and secret are form-urlencoded before base64.
func parseBasicAuth(header string) (id, secret string, ok bool) {
	const p = "Basic "
	if len(header) <= len(p) || !strings.EqualFold(header[:len(p)], p) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(p):]))
	if err != nil {
		return "", "", false
	}
	idPart, secretPart, found := strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}
	if u, err := url.QueryUnescape(idPart); err == nil {
		idPart = u
	}
	if u, err := url.QueryUnescape(secretPart); err == nil {
		secretPart = u
	}
	return idPart, secretPart, true
}

// resolveTokenApp loads the application a token row belongs to. Returns (nil,nil)
// for an unknown code so the handler answers invalid_grant without leaking which
// of code/app was missing.
func resolveTokenApp(ctx context.Context, db orm.DB, tok *schema.Token) (*schema.Application, error) {
	if tok == nil {
		return nil, nil
	}
	return store.GetApplicationByName(ctx, db, tok.Owner, tok.Application)
}

// appTTL is the access-token lifetime for an app (ExpireInHours, default
// schema.DefaultExpireInHours = 168h / 7 days).
func appTTL(app *schema.Application) time.Duration {
	if app.ExpireInHours > 0 {
		return time.Duration(app.ExpireInHours * float64(time.Hour))
	}
	return time.Duration(schema.DefaultExpireInHours * float64(time.Hour))
}

// refreshTTL is the refresh-token lifetime (RefreshExpireInHours); when unset
// it falls back to max(appTTL(app), schema.DefaultRefreshExpireInHours) (30
// days) so interactive sessions stay renewable instead of expiring with the
// access token.
func refreshTTL(app *schema.Application) time.Duration {
	if app.RefreshExpireInHours > 0 {
		return time.Duration(app.RefreshExpireInHours * float64(time.Hour))
	}
	return max(appTTL(app), time.Duration(schema.DefaultRefreshExpireInHours*float64(time.Hour)))
}

// ErrNoSigningCert is an application registered with no resolvable signing cert.
//
// It is a MISCONFIGURED REGISTRATION, not a bad request, and it is the one
// internal failure this endpoint names out loud. Everything else answers a bare
// `server_error` because describing it would build an oracle — but this describes
// the caller's own registration, reveals nothing about any credential, code or
// user, and is otherwise undiagnosable from outside: the user authenticates, the
// code is minted and redeemed, and only then does the exchange die on a 500 that
// looks exactly like an outage, with nothing but `{"error":"server_error"}` for
// the client to act on — which is why this one failure names itself.
//
// bootstrap.resolveCert now prevents an application from being CREATED this way;
// this is the answer for one that already was.
var ErrNoSigningCert = errors.New("token: application has no trusted signing cert")

// unsignableError is ErrNoSigningCert for ONE application: which registration,
// the cert it names, and why that cert cannot sign. The bare sentinel told an
// operator only that the app "has no signing cert" — wrong on its face for an
// app whose row plainly names one, which is the common case: an org adds a
// certificate, points its application at it, and is told it has none. The
// reason is the trust boundary (store.GetSigningCert): only a cert under a
// reserved platform owner signs, because only the platform holds signing keys
// (internal/keyring), so a cert an organization adds is never read for signing.
// Saying so, and saying what fixes it, is what makes the failure actionable.
//
// Everything it says is the caller's own registration, already readable on the
// application's public record; it names no key, credential, code or user.
type unsignableError struct {
	app     string // owner/name of the registration
	cert    string // the cert it names; "" when it names none
	why     string // what the name resolved to, in the operator's terms
	explain string // why that cannot sign, when the name alone does not say
	fix     string // what the operator does about it; "" for the default
}

func (e *unsignableError) Error() string { return "token: " + e.describe() }

// Unwrap keeps errors.Is(err, ErrNoSigningCert) true for every caller that asks.
func (e *unsignableError) Unwrap() error { return ErrNoSigningCert }

// describe is the error_description the token endpoint answers with.
func (e *unsignableError) describe() string {
	fix := e.fix
	if fix == "" {
		fix = " Create a cert for the organization (POST /v1/iam/certs with scope \"tenant\") and set " +
			"the application's cert to it, or ask a platform administrator to set it to one of the " +
			"platform's signing certs (a kid this issuer's JWKS publishes)."
	}
	return "application " + descSafe(e.app) + " " + e.why +
		", so no token can be issued for it." + e.explain + fix
}

// unsignable names why app.Cert resolved to nothing an application may sign with.
// cert is what the trusted resolution returned: nil, or the delegation key.
func unsignable(app *schema.Application, cert *schema.Cert) error {
	e := &unsignableError{app: app.Owner + "/" + app.Name, cert: app.Cert}
	switch {
	case strings.TrimSpace(app.Cert) == "":
		e.why = "names no signing cert"
	case cert != nil && cert.Delegates():
		e.why = "names the delegation key " + descSafe(app.Cert) +
			", which never signs an application's tokens"
	default:
		e.why = "names the signing cert " + descSafe(app.Cert) +
			", which is not one of the platform's signing certs"
		e.explain = " A cert added to an organization or an application signs only when it was " +
			"created as the organization's tenant cert; any other is a record, because only the " +
			"platform and the tenant key vault hold keys."
	}
	return e
}

// descSafe quotes a stored name for an error_description, whose characters RFC
// 6749 §5.2 confines to printable ASCII without `"` or `\`. A name is a tenant's
// input, so anything outside that set is replaced rather than trusted, and the
// length is capped.
func descSafe(s string) string {
	const limit = 128
	var b strings.Builder
	b.WriteByte('\'')
	for i, r := range s {
		if i >= limit {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' || r == '\'' {
			r = '?'
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// signerFor loads the application's signing cert from the trusted platform
// signing-cert owners and builds a Signer with the given canonical issuer. Using
// the same trusted resolution as the JWKS and verification keeps the three
// consistent: a token is signed by a key iam will also publish and verify.
func signerFor(ctx context.Context, db orm.DB, app *schema.Application, issuer string, at origin) (*Signer, error) {
	// An organization's application naming the organization's own cert signs with
	// it, under the organization's own issuer (tenant.go). Naming none, it falls to
	// the platform resolution below, which says what it can sign with. A tenant
	// signer intentionally carries no SuperAdmin trail so it can never sign one.
	if s, err := tenantSigner(ctx, db, app); s != nil || err != nil {
		return s, err
	}
	// A cert row of the application's own org that carries the tenant scope signs only
	// through the tenant path above, whatever the application is: it is never read as a
	// platform cert of the same name.
	if app.Cert != "" {
		row, err := store.GetCert(ctx, db, app.Owner, app.Cert)
		if err != nil {
			return nil, Unanswered("signing key", err)
		}
		if row != nil && row.Tenant() {
			return nil, &unsignableError{app: app.Owner + "/" + app.Name, cert: app.Cert,
				why: "names the organization's own cert " + descSafe(app.Cert) + ", which this application may not sign with",
				fix: " Only an application owned by and serving that organization, not shared and not the platform's, signs with its cert."}
		}
	}
	cert, err := store.GetSigningCert(ctx, db, app.Cert)
	if err != nil {
		return nil, Unanswered("signing key", err)
	}
	// An application never signs with the delegation key, whatever its row names:
	// that key is unpublished so that what it signs is refused everywhere a
	// delegated token is not understood, and an ordinary token signed by it would
	// be a token nobody can verify.
	if cert == nil || cert.Delegates() {
		return nil, unsignable(app, cert)
	}
	s, err := NewSignerFromCert(cert, app, issuer)
	if err != nil {
		return nil, err
	}
	s.trail = tokenTrail(ctx, db, at)
	if app.Platform {
		s.platform = app
	}
	return s, nil
}

// errReservedConfined is a grant whose subject lives in a reserved org but
// whose application serves another org.
var errReservedConfined = errors.New("oidc: reserved-org subject is confined to reserved-org applications")

// mintError answers a token-minting failure: the opaque `server_error` for
// anything internal, and a named one for the misconfiguration a client operator
// can actually act on. ONE place, so every grant answers alike.
func mintError(c *zip.Ctx, err error) error {
	// A grant that may have been issued is never invalid_grant or access_denied:
	// a client signs the person out on those.
	if httpx.Unconfirmed(err) {
		slog.Error("iam: a grant was not confirmed", "err", err)
		return tokenError(c, http.StatusGatewayTimeout, httpx.CodeUnconfirmed, "the grant may or may not have been issued")
	}
	if IsUnanswered(err) || httpx.Untried(err) {
		return tokenUnavailable(c)
	}
	if u := (*unsignableError)(nil); errors.As(err, &u) {
		return tokenError(c, 500, "server_error", u.describe())
	}
	if errors.Is(err, ErrNoSigningCert) {
		return tokenError(c, 500, "server_error",
			"this application has no signing cert, so no token can be issued for it")
	}
	// The grant's subject no longer names a usable user. That is the holder's
	// credential being dead, not this server being broken, so it is a 400
	// invalid_grant: a client that retries a 500 forever would spin, while
	// invalid_grant tells it to sign in again (RFC 6749 §5.2).
	if errors.Is(err, ErrNoSubject) {
		return tokenError(c, 400, "invalid_grant", "the grant's subject no longer names a user")
	}
	if errors.Is(err, errVoided) {
		return tokenError(c, 400, "invalid_grant", "the account ended its sign-ins; sign in again")
	}
	if errors.Is(err, ErrEmailRequired) {
		return tokenError(c, 400, "invalid_grant", ErrEmailRequired.Error())
	}
	if errors.Is(err, errReservedConfined) {
		return tokenError(c, 400, "invalid_grant", "the grant's subject may not use this application")
	}
	if errors.Is(err, ErrImpersonation) {
		return tokenError(c, 400, "invalid_grant", "the impersonation is no longer permitted")
	}
	if errors.Is(err, errReservedScope) {
		return tokenError(c, 400, "invalid_scope", "read:admin and write:admin are granted only to the platform's own applications")
	}
	return tokenError(c, 500, "server_error", "")
}

// signAccessToken signs a bare access token for a token row under the given
// issuer — the direct sign path the end-to-end test drives.
func signAccessToken(ctx context.Context, db orm.DB, app *schema.Application, tok *schema.Token, issuer string, ttl time.Duration, now time.Time) (string, error) {
	signer, err := signerFor(ctx, db, app, issuer, origin{})
	if err != nil {
		return "", err
	}
	id, err := userClaims(ctx, db, tok.User)
	if err != nil {
		return "", err
	}
	return signer.Sign(app, Identity{Id: id.Id, Name: id.Name, Type: id.Type, Orgs: id.Orgs}, tok.Scope, "", ttl, now)
}

// tokenIssuer is the canonical OIDC issuer for this request — the value discovery
// advertises and every token carries as `iss`. It routes through the ONE per-host
// issuer resolver (issuer.go), keyed on the TRUSTED request host (c.Host(), which
// ignores X-Forwarded-Host), so the value is always a pinned CONFIG issuer for the
// brand the ingress routed this request to — never a string interpolated from a
// request header. See resolveIssuer for the fail-closed resolution order; with
// no issuer installed it is an error, and nothing is minted or advertised.
func tokenIssuer(c *zip.Ctx) (string, error) {
	return resolveIssuer(c.Host())
}

// subjectOf is the OIDC `sub` for a user: its stable opaque Id (the cutover-
// continuity UUID legacy emits and the migrator preserves), falling back to the
// (owner/name) natural key ONLY for a pre-cutover row that carries no Id. It is
// the single place the subject is derived, so the token's `sub`, userinfo's `sub`,
// and the introspection `sub` can never disagree, and store.GetUserBySubject
// decodes exactly what this encodes (no "/" ⇒ resolve by Id).
func subjectOf(u *schema.User) string {
	if u == nil {
		return ""
	}
	if u.Id != "" {
		return u.Id
	}
	return u.Owner + "/" + u.Name
}

// Subject is the OIDC `sub` of a user, for a caller outside this package. It is
// a door onto subjectOf rather than a second derivation, because a value that
// names a principal two ways is the failure this file already carries the scar
// of: the DID and the token's `sub` must be the same string or they name two
// people.
func Subject(u *schema.User) string { return subjectOf(u) }

// identityOf is the ONE resolution of a loaded user into token claims: its stable
// `sub`, email, USERNAME, display name, ledger, and membership set
// (store.MemberOrgRefs — home org first, deduped). Every mint path — the
// code/refresh/password grant, the console's issue-user-token, and the RFC 8693
// exchange — builds its Identity here, so the `sub`, `orgs` claim and profile
// cannot be sourced three different ways.
//
// They were. Each of those paths separately wrote `name = DisplayName, else
// Name`, which put a human's display name in the claim the CLI files its
// credential under: a login as "z" minted `name: "Grace Hopper"` and every
// downstream surface then named a principal that does not exist. `name` is the
// username here and nowhere else decides.
// The DID and the wallet set are resolved here for the reason everything else
// is: they are facts about the PRINCIPAL, so a mint path that resolved them
// itself could answer differently for one token than the next. The DID is
// derived from the very subject this function computes, so the two identifiers
// on a token can never name two people.
func identityOf(ctx context.Context, db orm.DB, u *schema.User) (Identity, error) {
	refs, err := store.MemberOrgRefs(ctx, db, u)
	if err != nil {
		return Identity{}, Unanswered("memberships", err)
	}
	wallets := walletRefs(ctx, db, u)
	sub := subjectOf(u)
	return Identity{
		Id:            sub,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		Name:          u.Name,
		Display:       u.DisplayName,
		Billing:       store.BillingAccount(u, refs),
		Type:          kindOf(u),
		Orgs:          refs,
		Wallets:       wallets,
		DID:           schema.DID(sub),
	}, nil
}

// walletRefs is the wallet claim of u, omitted when the store does not answer: it
// describes the principal and authorizes nothing, so a token without it is still
// a correct token, and refusing to mint would take sign-in down for every account.
func walletRefs(ctx context.Context, db orm.DB, u *schema.User) []schema.WalletRef {
	wallets, err := store.WalletRefs(ctx, db, u)
	if err != nil {
		log.Printf("oidc: %v", Unanswered("wallets", err))
	}
	return wallets
}

// kindOf classifies a user row for token claims: a machine account (service
// account) carries schema.Program on every token-minting boundary so downstream
// verifiers and authz.Claims.Sudo never mistake a machine for a human SuperAdmin.
func kindOf(u *schema.User) string {
	if u != nil && u.Machine() {
		return schema.Program
	}
	return ""
}

// userClaims resolves the token-facing Identity for a token row's (owner/name)
// User key, in ONE lookup, through identityOf.
//
// A SUBJECT THAT NAMES NO USER FAILS THE MINT. It used to yield the passed-in id
// as sub and an otherwise zero Identity, on the reasoning that omitting a profile
// claim is safer than forging one. That is true of the profile and false of the
// rest: the nameless Identity carries no Name, no Orgs and no Billing either, and
// downstream those absences are not "unknown", they are ANSWERS. account.Payer
// reads a missing name in the signup org as "not a person" and bills the account
// beside it — the platform's own. So the safest-looking value in this function was
// a credential that spends a balance its holder was never granted.
//
// The subject can stop resolving while a live token still pins it: the refresh
// grant copies its predecessor's User key forward at every rotation, so a user
// that is deleted, or RE-KEYED underneath that key (which founding a personal org
// does), leaves a token family whose every future rotation mints one of these. It
// renews itself, which is why refusing at the mint is the fix and not a check at
// one endpoint.
//
// The two failures are DIFFERENT and must not be flattened. A store error is a
// fault — the row may well exist — so the request fails and the caller retries.
// A resolved-but-absent row is a dead credential: the grant's subject is gone, the
// holder must obtain a new one, and no retry will help.
//
// Gone, banned and soft-deleted are ONE answer here: none of them may be handed a
// fresh credential. The password grant already refused the latter two before
// minting; the code, device and refresh grants did not, so a ban took effect
// everywhere except on the paths that renew access. Stated once, at the single
// place every grant resolves its subject, rather than three times across three grants.
//
// This never touches a machine: client_credentials signs its own Identity from the
// app (see clientCredentialsGrant) and never calls this. Every path that does is a
// grant made to a PERSON, where the user row must exist by construction.
func userClaims(ctx context.Context, db orm.DB, userID string) (Identity, error) {
	owner, uname := splitSub(userID)
	if owner == "" || uname == "" {
		return Identity{}, ErrNoSubject
	}
	u, err := store.GetUserByName(ctx, db, owner, uname)
	if err != nil {
		return Identity{}, Unanswered("subject", err)
	}
	if u == nil || u.IsDeleted || u.IsForbidden {
		return Identity{}, ErrNoSubject
	}
	return identityOf(ctx, db, u)
}

// ErrNoSubject is a grant whose subject no longer names a usable user: deleted,
// banned, or re-keyed while a token that pinned the old key was still alive. It is
// a dead credential rather than a fault, so the token endpoint answers
// invalid_grant — the holder must sign in again, and a retry cannot help.
var ErrNoSubject = errors.New("oidc: the grant's subject no longer names a user")

// machineBillingAccount decides WHICH LEDGER a MACHINE credential spends from.
//
// A client_credentials token has no person behind it — the app IS the org acting
// — so it spends the ORG POOL. That is already what account.Payer's shape rule
// concludes for a machine in EVERY org but one: the rule makes the signup org
// special and hands anyone in it a PERSONAL wallet. A machine has no person, so
// that wallet is a ghost — no funding path can name "<signupOrg>/<appName>", an
// admin grant credits the pool and a deposit names a real member — leaving it $0
// forever while the org's balance sits one key away. Hanzo's own first-party
// services all authenticate this way and all live in the signup org, so every one
// of them billed a wallet that could not be funded and 402'd against a funded org.
//
// The claim is not new authority, it is the same answer stated where it cannot be
// lost: Payer only INFERRED machine-ness before, from a User.Type a user can set
// on themselves, and no layer populated it on the token path at all.
//
// THE AUTHORITY WAS ALREADY CHECKED, at registration. Pointing an application at
// an org requires SuperAdmin or that org's own admin (applications.
// authorizeOrganization → authz.CanSetOrg), which is the SAME bar billingAccountFor
// applies to a person before it names the pool. A plain member of the signup org
// cannot register an app there, so this cannot become the free-rider path onto the
// platform's balance that the personal-wallet rule exists to prevent.
//
// Only the app's OWN organization is ever named — the same value the `owner` claim
// carries — so a machine token can never name another tenant's ledger, and an
// org-less app yields the zero Account, hence no claim and the unchanged fallback.
func machineBillingAccount(org string) string {
	return account.Org(org).String()
}

// splitSub splits a subject "owner/name" into its two parts.
func splitSub(sub string) (owner, name string) {
	owner, name, _ = strings.Cut(sub, "/")
	return owner, name
}

// hashToken is the SHA-256 hex digest used to index a stored token by a
// presented bearer/refresh string without keeping the plaintext on the lookup
// path.
func hashToken(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// hasScope reports whether a space-delimited scope string contains want.
func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

// newFamilyID derives a stable refresh-family id for a fresh grant from the
// code row's identity — the anchor every rotation of this grant shares.
func newFamilyID(tok *schema.Token) string {
	return tok.Owner + "/" + tok.Name
}

// isInternalApp reports whether an application is an internal service identity
// (<org>-iam), which may never obtain a token on the public token endpoint.
func isInternalApp(app *schema.Application) bool {
	return strings.HasSuffix(app.Name, "-iam")
}

// publicTokenEndpointForbidden reports whether an application must NEVER obtain a
// token on the PUBLIC token endpoint (the client_credentials and password grants).
// It is the ONE gate both grants apply — two disjoint reasons, one predicate:
//
//   - an internal service identity (<org>-iam), which authenticates through the
//     operator's private provisioning path, never the public endpoint; and
//   - an app that SERVES a reserved system org (admin/built-in/app — policy.IsReservedOrg):
//     a platform-internal client whose tokens have no business being minted by a
//     public request. Even though such a token already resolves to NO authority (its
//     subject "admin/<app>" has no user row, so authz grants it nothing — token.go /
//     authz.principal), refusing it at the endpoint makes the invariant STRUCTURAL: an
//     admin-org app cannot mint on the public endpoint, period, independent of how the
//     principal resolver later evolves. Fail-secure defense in depth.
func publicTokenEndpointForbidden(app *schema.Application) bool {
	return isInternalApp(app) || policy.IsReservedOrg(app.Organization)
}

// redeemErrToResponse maps a RedeemCode error to the RFC 6749 error body.
func redeemErrToResponse(c *zip.Ctx, err error) error {
	switch err {
	case ErrCodeUsed:
		return tokenError(c, 400, "invalid_grant", "authorization code already used")
	case ErrCodeExpired:
		return tokenError(c, 400, "invalid_grant", "authorization code expired")
	case ErrClientMismatch:
		return tokenError(c, 400, "invalid_grant", "client mismatch")
	case ErrPKCEMismatch, ErrPKCEMissing, ErrPKCEPlainRejected:
		return tokenError(c, 400, "invalid_grant", "PKCE verification failed")
	case ErrCodeUnknown:
		return tokenError(c, 400, "invalid_grant", "invalid authorization code")
	default:
		return tokenError(c, 400, "invalid_grant", "authorization code rejected")
	}
}
