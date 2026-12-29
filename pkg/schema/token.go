// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"hanzo.ai/orm"
)

// Inference is the scope of a DELEGATED token: one a confidential client obtained
// for a person so that a process it runs on their behalf can make model calls,
// and do nothing else (iam LLM.md "Delegation").
//
// A token whose scope names it is CONFINED. A resource server serves it only the
// addresses that answer a model call, and IAM accepts it as a bearer nowhere on
// its own surface. A scope only ever narrows, so the rule holds for any token that
// names it, however it was minted: a person who asks for it at sign-in confines
// their own token and gains nothing.
const (
	Inference            = "ai:inference"
	DelegatedResearch    = "research"
	DelegatedWorkflowGPU = "workflow:gpu"
	// DelegatedRoute prefixes a scope that names one address the token is for,
	// route:<METHOD>:<path>. A delegation that names routes reaches those and
	// nothing else; which of them may be named at all is the resource server's to
	// decide.
	DelegatedRoute = "route:"
)

// A delegation names at most maxRoutes routes, each path at most maxRoutePath
// bytes.
const (
	maxRoutes    = 32
	maxRoutePath = 128
)

var routeScope = regexp.MustCompile(`^route:(GET|POST|PUT|PATCH|DELETE):/v1(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$`)

// Routes is the method-and-path pairs scope names, in the order it names them.
func Routes(scope string) []Route {
	var out []Route
	for _, f := range strings.Fields(scope) {
		rest, ok := strings.CutPrefix(f, DelegatedRoute)
		if !ok {
			continue
		}
		method, path, ok := strings.Cut(rest, ":")
		if ok {
			out = append(out, Route{Method: method, Path: path})
		}
	}
	return out
}

// Route is one address by the method that reaches it.
type Route struct{ Method, Path string }

// Scope is r as a scope value.
func (r Route) Scope() string { return DelegatedRoute + r.Method + ":" + r.Path }

// Confined reports whether scope — the space-separated OAuth list (RFC 6749
// §3.3) — names Inference.
func Confined(scope string) bool {
	return slices.Contains(strings.Fields(scope), Inference)
}

// DelegationScope validates and canonicalizes the scope requested on an RFC 8693
// actor delegation. Every delegation MUST carry Inference (so Confined holds on
// every token signed by CertDelegation), and may add either the autonomous-science
// sub-scopes (DelegatedResearch, DelegatedWorkflowGPU) or the routes it is for
// (DelegatedRoute), never both; any general OAuth/OIDC or unknown scope is
// rejected, and so is a route whose path is not literal.
func DelegationScope(scope string) (string, bool) {
	fields := strings.Fields(scope)
	if len(fields) == 0 {
		return "", false
	}
	var hasInference, hasResearch, hasGPU bool
	var routes []string
	for _, f := range fields {
		switch {
		case f == Inference:
			hasInference = true
		case f == DelegatedResearch:
			hasResearch = true
		case f == DelegatedWorkflowGPU:
			hasGPU = true
		case routeScope.MatchString(f) && len(f)-strings.Index(f, "/") <= maxRoutePath:
			routes = append(routes, f)
		default:
			return "", false
		}
	}
	slices.Sort(routes)
	routes = slices.Compact(routes)
	if !hasInference || len(routes) > maxRoutes || (len(routes) > 0 && (hasResearch || hasGPU)) {
		return "", false
	}
	out := []string{Inference}
	if hasResearch {
		out = append(out, DelegatedResearch)
	}
	if hasGPU {
		out = append(out, DelegatedWorkflowGPU)
	}
	return strings.Join(append(out, routes...), " "), true
}

// Token is an issued OAuth2/OIDC token record (v1 the legacy surface `token`, v2 kind
// "tokens"). One row is the authorization-server's persistent memory of a
// single grant: the short-lived authorization code and its PKCE challenge, the
// minted access and refresh tokens (stored verbatim for reissue plus as salted
// hashes for constant-shape lookup), the scope, token type, lifetimes, and the
// RFC 8707 resource indicator that binds the grant to an audience. It ties an
// application, its organization, and the authenticated user together for the
// life of the session. Field complete against the v1 row so no credential,
// challenge, or lifetime is lost on migration — a dropped field here is lost
// auth state. Identity is the (Owner, Name) pair; the orm string key is
// "owner/name".
//
// Code, AccessTokenHash, and RefreshTokenHash carry orm:"index": v1 resolves a
// live grant by presented code or by the hash of a bearer/refresh token, so
// those columns are the hot lookup paths and stay indexed. Owner, Name, and
// CreatedTime are indexed for owner-scoped listing in newest-first order.
// AccessToken and RefreshToken are the full secret material (v1 mediumtext) and
// are left unindexed — lookups go through the hash siblings, never the plaintext.
type Token struct {
	orm.Model[Token]

	Owner       string `json:"owner" orm:"index"`
	Name        string `json:"name" orm:"index"`
	CreatedTime string `json:"createdTime" orm:"index" url:"-"`

	Application  string `json:"application"`
	Organization string `json:"organization"`
	User         string `json:"user" orm:"index"`

	Code                string `json:"code" orm:"index" url:"-"`
	UserCode            string `json:"userCode,omitempty" orm:"index" url:"-"`
	AccessToken         string `json:"accessToken" url:"-"`
	RefreshToken        string `json:"refreshToken" url:"-"`
	AccessTokenHash     string `json:"accessTokenHash" orm:"index" url:"-"`
	RefreshTokenHash    string `json:"refreshTokenHash" orm:"index" url:"-"`
	ExpiresIn           int    `json:"expiresIn" url:"-"`
	Scope               string `json:"scope" url:"-"`
	TokenType           string `json:"tokenType" url:"-"`
	CodeChallenge       string `json:"codeChallenge" url:"-"`
	CodeChallengeMethod string `json:"codeChallengeMethod" url:"-"`
	CodeIsUsed          bool   `json:"codeIsUsed" url:"-"`
	CodeExpireIn        int64  `json:"codeExpireIn" url:"-"`
	Resource            string `json:"resource" url:"-"` // RFC 8707 resource indicator

	// Denied records that the person a device authorization (UserCode set) was shown
	// to refused it. The device's next poll is told access_denied once and the
	// code is burned (device.go); until then it cannot be approved.
	Denied bool `json:"denied,omitempty" url:"-"`

	// Where and when a device authorization was STARTED, shown to the person asked to
	// approve it: the device is the requester's, not theirs, and the one thing a
	// stranger's request cannot hide is that it comes from somewhere else. RequestIp is
	// the address the edge saw connect, RequestCountry the edge's two-letter answer
	// for it, Requested the unix second. Polled is the last poll in unix milliseconds,
	// which is what the interval of RFC 8628 §3.5 is held to.
	RequestIp      string `json:"requestIp,omitempty" url:"-"`
	RequestCountry string `json:"requestCountry,omitempty" url:"-"`
	Requested      int64  `json:"requested,omitempty" url:"-"`
	Polled         int64  `json:"polled,omitempty" url:"-"`

	// LoginHint is the address an agent registration (internal/oidc agent.go) named
	// as the person it acts for, normalized. Only the account whose VERIFIED email is
	// this address may approve the registration; empty on every other row.
	LoginHint string `json:"loginHint,omitempty" url:"-"`

	// Minter is the account ("owner/name") whose administrator filed a runner credential
	// (internal/oidc runner.go). Every exchange of the credential asks again whether it
	// still holds the owner role of the organization the runner is for; empty on every
	// other row, and a credential that names none exchanges for nothing.
	Minter string `json:"minter,omitempty" url:"-"`

	// RedirectUri binds the authorization code to the exact redirect URI of the
	// authorize request (RFC 6749 §4.1.3): the token endpoint refuses a code
	// redeemed with a different redirect_uri, closing code-injection across a
	// client's registered URIs.
	RedirectUri string `json:"redirectUri,omitempty" url:"-"`

	// Nonce is the OIDC authorize nonce, stored on the code and echoed into the
	// id_token minted at the exchange (OIDC Core §3.1.3.6) so a relying party
	// binds the id_token to its own request and detects replay.
	Nonce string `json:"nonce,omitempty" url:"-"`

	// Refresh-token rotation state (v2). Each refresh belongs to a family (the
	// grant); rotation mints a new row in the same family and marks the prior
	// one consumed. Presenting a consumed refresh is reuse — the whole family is
	// revoked (RFC 9700 §4.14.2). RefreshExpireIn is the refresh token's own
	// absolute expiry (unix), independent of the access token's shorter life.
	RefreshFamily   string `json:"refreshFamily,omitempty" orm:"index" url:"-"`
	RefreshConsumed bool   `json:"refreshConsumed,omitempty" url:"-"`
	RefreshExpireIn int64  `json:"refreshExpireIn,omitempty" url:"-"`

	// PublicGrant records that this grant was established WITHOUT client
	// authentication — a PKCE code exchange from a client that presented no
	// secret. Whether a client is confidential is a property of the GRANT, not
	// only of the registration: `hanzo-cli` and every @hanzo/iam SPA keep a
	// registered secret for a BACKEND path while the surface that actually signs
	// in is a public PKCE client that cannot hold one. authorizationCodeGrant
	// already makes exactly that bounded relaxation; this is the same fact,
	// recorded so refreshTokenGrant can honour it instead of demanding a secret
	// the client never had (which 401s invalid_client and kills the session at
	// the access token's expiry). Carried across rotation, so the second refresh
	// behaves like the first.
	PublicGrant bool `json:"publicGrant,omitempty" url:"-"`

	// Device records that this grant was established by an RFC 8628 approval.
	// Its tokens name the approver's tenancy without any reserved org, because
	// the approval is one click on a code anybody can start. Carried across
	// rotation, like PublicGrant.
	Device bool `json:"device,omitempty" url:"-"`

	// EndsAt is when the grant itself ends (unix), for a sign-in that asked to be
	// shorter than its application's lifetimes. No access or refresh token of the
	// grant outlives it. Carried across rotation, so renewing never moves it; 0
	// when the sign-in asked for no end.
	EndsAt int64 `json:"endsAt,omitempty" url:"-"`

	// Actor is the SuperAdmin ("owner/name") who opened this grant AS its User —
	// impersonation, /v1/iam/impersonate — and Reason is why they said they did.
	// Both empty on every grant a person established themselves. A grant with an
	// Actor mints a short access token that names the actor in `act` and carries
	// `imp`, and never a refresh token (issueTokens), and /v1/iam/signin refuses
	// its code, so it cannot become a session at the issuer.
	Actor  string `json:"actor,omitempty" url:"-"`
	Reason string `json:"reason,omitempty" url:"-"`
}

// Issued is when the grant the row records was given, in Unix seconds, or 0 when
// the row states no time: the later of the row's creation and its CreatedTime,
// which an approval sets for a grant a person gives after the row was made.
func (t *Token) Issued() int64 {
	var at int64
	if !t.CreatedAt.IsZero() {
		at = t.CreatedAt.Unix()
	}
	if given, err := time.Parse(time.RFC3339, t.CreatedTime); err == nil {
		at = max(at, given.Unix())
	}
	return at
}

// Grants reports whether the row can still grant something at now: an access token
// not yet expired, a refresh token not yet expired, a code not yet redeemed, or a
// request a person is asked to approve.
func (t *Token) Grants(now int64) bool {
	switch {
	case t.UserCode != "":
		return true
	case t.Code != "" && !t.CodeIsUsed && (t.CodeExpireIn == 0 || now <= t.CodeExpireIn):
		return true
	case t.RefreshTokenHash != "" && (t.RefreshExpireIn == 0 || now <= t.RefreshExpireIn):
		return true
	case t.AccessTokenHash != "":
		// A code is redeemed by CodeExpireIn at the latest, and the access token
		// lives from then.
		from := max(t.Issued(), t.CodeExpireIn)
		return t.ExpiresIn <= 0 || t.Issued() == 0 || now <= from+int64(t.ExpiresIn)
	}
	return false
}
