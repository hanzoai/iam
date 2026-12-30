// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"math"
	"strconv"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// RFC 8693 OAuth 2.0 Token Exchange — the standard delegation / act-on-behalf-of
// flow, and the replacement for the the legacy surface `issue-user-token` verb (HIP-0111).
// A trusted, allow-listed confidential client presents a `subject_token`
// identifying the end user it acts for and receives a fresh access token bound to
// that user and re-scoped (RFC 8707 `resource`/`audience`) to a downstream
// resource server — indistinguishable from a token the user obtained directly, so
// a BFF can forward it and the resource server scopes on the validated `owner`.
//
// It reuses the same red-hardened controls as the other on-behalf-of primitives:
// the mint allow-list is matched by the globally-unique clientId ONLY, acting for
// a reserved-org (`admin`/`built-in`) subject needs the separate admin capability,
// and every exchange is audit-logged.

const (
	grantTypeTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccessToken     = "urn:ietf:params:oauth:token-type:access_token"
	subjectTokenTypeAccess   = "urn:ietf:params:oauth:token-type:access_token"
	subjectTokenTypeIDToken  = "urn:ietf:params:oauth:token-type:id_token"
	subjectTokenTypeJWTToken = "urn:ietf:params:oauth:token-type:jwt"
)

// tokenExchangeGrant handles grant_type=urn:ietf:params:oauth:grant-type:token-exchange.
func tokenExchangeGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	// 1) Authenticate the acting client and enforce the exchange capability. A
	//    public client can never exchange; the allow-list is keyed on clientId only.
	clientID, clientSecret := clientAuth(c)
	if clientID == "" {
		return tokenErrorClient(c, "client authentication required")
	}
	clientApp, err := store.GetApplicationByClientId(ctx, db, clientID)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	if clientApp == nil || clientApp.ClientSecret == "" || !clientApp.Proves(clientSecret) {
		return tokenErrorClient(c, "client authentication failed")
	}
	// A delegation names its subject rather than proving it (delegate.go). It has
	// its own allow-list and its own rules, and nothing below applies to it.
	if param(c, "requested_subject") != "" {
		return delegate(c, db, clientApp)
	}
	if !mintAllowed(clientApp) {
		return tokenError(c, 403, "unauthorized_client", "client is not permitted for token exchange")
	}

	// 2) The subject_token identifies the user to act for (RFC 8693 §2.1, required).
	//    Its type, if given, must be a token type we verify.
	subjectToken := param(c, "subject_token")
	if subjectToken == "" {
		return tokenError(c, 400, "invalid_request", "subject_token is required")
	}
	if st := param(c, "subject_token_type"); st != "" &&
		st != subjectTokenTypeAccess && st != subjectTokenTypeIDToken && st != subjectTokenTypeJWTToken {
		return tokenError(c, 400, "invalid_request", "unsupported subject_token_type")
	}
	claims, err := verifyToken(ctx, db, subjectToken)
	if IsUnanswered(err) {
		return tokenUnavailable(c)
	}
	if err != nil {
		return tokenError(c, 400, "invalid_grant", "subject_token is invalid or expired")
	}
	if claims.Subject == "" {
		return tokenError(c, 400, "invalid_grant", "subject_token carries no subject")
	}
	// A confined token is exchanged for nothing: the exchange would hand back the
	// person's whole authority for a credential that was given model calls only. Nor
	// is a runner's: it is the Factory's credential and a bearer here nowhere.
	if schema.Confined(claims.Scope) || claims.Runner != nil {
		return tokenError(c, 400, "invalid_grant", "a confined token is not exchanged")
	}
	// Resolve the acted-for user from the subject_token's `sub` — which is now the
	// stable UUID for a v2-minted token (store.GetUserBySubject decodes Id-or-name).
	user, err := store.GetUserBySubject(ctx, db, claims.Subject)
	if err != nil {
		return tokenUnread(c, "subject", err)
	}
	if user == nil || user.IsForbidden || user.IsDeleted {
		return tokenError(c, 400, "invalid_grant", "the subject is unknown or forbidden")
	}
	// A subject_token its account has voided since is exchanged for nothing.
	var issued int64
	if claims.IssuedAt != nil {
		issued = claims.IssuedAt.Unix()
	}
	if user.Voids(issued) {
		return tokenError(c, 400, "invalid_grant", "subject_token is invalid or expired")
	}
	// Every authority claim is the TARGET USER's, read from the resolved row —
	// never split from the (now-opaque) subject.
	owner := user.Owner
	natural := user.Owner + "/" + user.Name

	// 3) A reserved-org subject — every SuperAdmin (schema.User.SuperAdmin) lives
	//    in one — is a cross-tenant identity: gate it behind the separate
	//    admin-exchange capability. The owner is read off the RESOLVED row, never
	//    split from the subject.
	if policy.IsSigningOwner(owner) && !adminMintAllowed(clientApp) {
		return tokenError(c, 403, "access_denied", "not permitted to act for a reserved-org subject")
	}

	// 4) The requested audience (RFC 8707) — resource wins, then audience, else the
	//    subject's own app. requested_token_type, if given, must be an access token.
	if rt := param(c, "requested_token_type"); rt != "" && rt != tokenTypeAccessToken {
		return tokenError(c, 400, "invalid_request", "only an access_token may be requested")
	}
	aud := resourceOf(c)
	if aud == "" {
		aud = defaultUserAudience(ctx, db, user, clientApp)
	}

	// 5) Mint for the subject, scoped to the requested audience, azp = the acting
	//    client (records who exchanged). Signed under the trusted cert + issuer.
	iss, err := tokenIssuer(c)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	signer, err := signerFor(ctx, db, clientApp, iss, originOf(c))
	if IsUnanswered(err) {
		return tokenUnavailable(c)
	}
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	// A caller may ask for LESS life than the application declares and never more.
	// A credential handed to a process that ends — a leased sandbox, one job — should
	// die no later than the process does, and the client is the only party that knows
	// when that is. The clamp runs one way, so the request can shorten the token and
	// nothing about it can lengthen the application's own lifetime.
	ttl := shorter(c, appTTL(clientApp))
	// Nor does it outlive the token it was exchanged for, so a sign-in asked to
	// end sooner still ends then.
	if claims.ExpiresAt != nil {
		ttl = min(ttl, claims.ExpiresAt.Sub(now))
	}
	scope := forgeScoped(clientApp, param(c, "scope"))
	id, err := identityOf(ctx, db, user) // the ONE user→claims resolution
	if err != nil {
		return tokenUnavailable(c)
	}
	// An impersonated subject_token stays impersonated: the operator rides forward
	// in `act` beside `imp`. An exchange is never how an impersonation sheds its
	// mark or its clock.
	actor := ""
	if claims.Imp {
		if actor, err = Operator(ctx, db, claims); IsUnanswered(err) {
			return tokenUnavailable(c)
		} else if err != nil {
			trail{actor: actorKey(claims.Act), target: natural, client: clientApp.ClientId, ip: httpx.ClientIP(c),
				method: "POST", uri: PathToken, org: owner}.record(ctx, db, 400, "the impersonation is no longer permitted")
			return tokenError(c, 400, "invalid_grant", "the impersonation is no longer permitted")
		}
		id.Act, id.Imp = claims.Act, true
		ttl = min(ttl, impersonationTTL)
	}
	access, err := signer.SignUserToken(id, owner, aud, clientApp.ClientId, scope, ttl, now)
	if err != nil {
		return mintError(c, err)
	}

	row := &schema.Token{
		Owner:           owner,
		Application:     clientApp.Name,
		Organization:    owner,
		User:            natural, // the row's User stays the (owner/name) key
		Scope:           scope,
		TokenType:       "Bearer",
		ExpiresIn:       int(ttl.Seconds()),
		AccessTokenHash: hashToken(access),
		Actor:           actor,
	}
	row.Name = "tx-" + hashToken(access)[:32]
	if err := grantRow(ctx, db, row, issued); err != nil {
		return mintError(c, err)
	}
	auditMint(ctx, db, c, schema.ActionTokenExchange, clientApp.ClientId, natural)
	if actor != "" {
		trail{actor: actor, target: natural, client: clientApp.ClientId, ip: httpx.ClientIP(c),
			method: "POST", uri: PathToken, org: owner, ttl: ttl}.record(ctx, db, 200, "")
	}

	// 6) RFC 8693 §2.2 response.
	return c.JSON(200, map[string]any{
		"access_token":      access,
		"issued_token_type": tokenTypeAccessToken,
		"token_type":        "Bearer",
		"expires_in":        int(ttl.Seconds()),
		"scope":             scope,
	})
}

// shorter is ttl, or the lifetime the request asks for when that is shorter.
func shorter(c *zip.Ctx, ttl time.Duration) time.Duration {
	if want := seconds(param(c, "lifetime")); want > 0 {
		return min(ttl, want)
	}
	return ttl
}

// endsAt is when a sign-in given now ends (unix), when the request asks for a
// lifetime; 0 when it asks for none.
func endsAt(c *zip.Ctx, now time.Time) int64 {
	if want := seconds(param(c, "lifetime")); want > 0 {
		return now.Add(want).Unix()
	}
	return 0
}

// seconds reads a requested duration in whole seconds. Absent, unparseable or
// non-positive all mean the caller asked for nothing, which leaves the
// application's own lifetime standing rather than failing the exchange over a
// field that only ever narrows what it already grants.
func seconds(s string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(min(n, int(math.MaxInt64/time.Second))) * time.Second
}
