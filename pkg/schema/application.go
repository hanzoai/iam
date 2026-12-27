// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// This file carries the full Phase-1 field set for the `applications` entity
// (v1 the legacy surface `application`). The kind is registered once, centrally, in
// schema.go's init(); nothing is registered here.
//
// Storage model: hanzoai/orm persists each Application as one JSON document in
// the shared _entities table (kind = "applications"), so v1 xorm column types
// (varchar/mediumtext/text/bool/int) carry no meaning and are dropped. Nested
// slices and structs live inline in that document — no serialize sibling is
// needed. The three v1 xorm:"-" members (OrganizationObj, CertPublicKey,
// CertObj) are read-time joins, never persisted; they are marked orm:"-" and
// omitempty so a write round-trips them as absent.

package schema

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
)

// DefaultExpireInHours is the access-token lifetime an application that declares
// none is issued (168 hours = 7 days = 1 full week). ONE value with ONE home:
// the token endpoint falls back to it (oidc.appTTL), the bootstrap upsert seeds
// a new registration with it, and the provision validator measures a declared
// refresh lifetime against it.
const DefaultExpireInHours = 168.0

// DefaultRefreshExpireInHours is the refresh-token lifetime an application that
// declares none is issued (720 hours = 30 days). ONE value with ONE home: the
// token endpoint falls back to max(appTTL(app), DefaultRefreshExpireInHours)
// (oidc.refreshTTL) and the bootstrap upsert seeds a new registration with it,
// so interactive logins never inherit a dead-on-arrival refresh token.
const DefaultRefreshExpireInHours = 720.0

// SigninMethod is one enabled authentication method on an application
// (e.g. Password, Verification code, WebAuthn, Face ID) with its display
// label and applicability rule.
type SigninMethod struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Rule        string `json:"rule"`
}

// SignupItem is one field rendered on the application's sign-up form, with
// its visibility, requirement, and validation rule.
type SignupItem struct {
	Name        string   `json:"name"`
	Visible     bool     `json:"visible"`
	Required    bool     `json:"required"`
	Prompted    bool     `json:"prompted"`
	Type        string   `json:"type"`
	CustomCss   string   `json:"customCss"`
	Label       string   `json:"label"`
	Placeholder string   `json:"placeholder"`
	Options     []string `json:"options"`
	Regex       string   `json:"regex"`
	Rule        string   `json:"rule"`
}

// SigninItem is one element of the application's customizable sign-in page
// layout, carrying its per-element CSS and rule.
type SigninItem struct {
	Name        string `json:"name"`
	Visible     bool   `json:"visible"`
	Label       string `json:"label"`
	CustomCss   string `json:"customCss"`
	Placeholder string `json:"placeholder"`
	Rule        string `json:"rule"`
	IsCustom    bool   `json:"isCustom"`
}

// SamlItem is one SAML assertion attribute mapping emitted for this
// application.
type SamlItem struct {
	Name       string `json:"name"`
	NameFormat string `json:"nameFormat"`
	Value      string `json:"value"`
}

// JwtItem is one extra claim projected into issued access/ID tokens.
type JwtItem struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Value    string `json:"value"`
	Type     string `json:"type"`
}

// ScopeItem is one OAuth2/OIDC scope the application may request, plus the
// MCP tool names that scope authorizes.
type ScopeItem struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	Description string   `json:"description"`
	Tools       []string `json:"tools"`
}

// ScopeToken reports whether s is one scope as RFC 6749 §3.3 spells it:
// scope-token = 1*( %x21 / %x23-5B / %x5D-7E ). A token's `scope` claim is
// scope-tokens joined by spaces (RFC 9068 §2.2.3), so a name outside the grammar
// reads as something other than the one scope declared: "openid write:admin" is
// two.
func ScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ReservedScope reports whether s is a scope a resource server reads as site
// administration: the forge's read:admin and write:admin. IAM grants and signs
// one only for a platform application (Application.Platform), and only a
// SuperAdmin declares one (internal/applications authorizeScopes).
func ReservedScope(s string) bool {
	return s == "read:admin" || s == "write:admin"
}

// ErrScopeName refuses an application declaring a scope whose name is not one
// RFC 6749 §3.3 scope-token.
var ErrScopeName = errors.New("a scope name is one RFC 6749 scope-token: printable ASCII, no space, no '\"' and no '\\'")

// ProviderItem binds a federated identity Provider into an application and
// records how it may be used (sign-up/sign-in/unlink), its binding rule, and
// the resolved Provider on read.
type ProviderItem struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`

	CanSignUp    bool      `json:"canSignUp"`
	CanSignIn    bool      `json:"canSignIn"`
	CanUnlink    bool      `json:"canUnlink"`
	BindingRule  *[]string `json:"bindingRule"`
	CountryCodes []string  `json:"countryCodes"`
	Prompted     bool      `json:"prompted"`
	SignupGroup  string    `json:"signupGroup"`
	Rule         string    `json:"rule"`
	Provider     *Provider `json:"provider" orm:"-"`
}

// ScopeDescription documents one custom scope surfaced on the consent screen.
type ScopeDescription struct {
	Scope       string `json:"scope"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
}

// Application is an OAuth2/OIDC client and its hosted-login configuration
// (v1 the legacy surface `application`). It is owner-scoped and uniquely named within its
// owner; the (Owner, Name) pair is the natural key, materialized as the orm id
// "<owner>/<name>". Every field below is field-complete with v1 so no auth
// configuration is lost across the cutover.
type Application struct {
	orm.Model[Application]

	Owner       string `json:"owner"`
	Name        string `json:"name"`
	CreatedTime string `json:"createdTime" url:"-"`

	DisplayName                  string          `json:"displayName" url:"-"`
	Category                     string          `json:"category" url:"-"`
	Type                         string          `json:"type" url:"-"`
	Scopes                       []*ScopeItem    `json:"scopes"`
	Logo                         string          `json:"logo" url:"-"`
	Title                        string          `json:"title" url:"-"`
	Favicon                      string          `json:"favicon" url:"-"`
	Order                        int             `json:"order" url:"-"`
	HomepageUrl                  string          `json:"homepageUrl" url:"-"`
	Description                  string          `json:"description" url:"-"`
	Organization                 string          `json:"organization"`
	Cert                         string          `json:"cert" url:"-"`
	DefaultGroup                 string          `json:"defaultGroup" url:"-"`
	HeaderHtml                   string          `json:"headerHtml" url:"-"`
	EnablePassword               bool            `json:"enablePassword" url:"-"`
	EnableSignUp                 bool            `json:"enableSignUp" url:"-"`
	DisableSignin                bool            `json:"disableSignin" url:"-"`
	EnableSigninSession          bool            `json:"enableSigninSession" url:"-"`
	EnableAutoSignin             bool            `json:"enableAutoSignin" url:"-"`
	EnableCodeSignin             bool            `json:"enableCodeSignin" url:"-"`
	EnableExclusiveSignin        bool            `json:"enableExclusiveSignin" url:"-"`
	EnableSamlCompress           bool            `json:"enableSamlCompress" url:"-"`
	EnableSamlC14n10             bool            `json:"enableSamlC14n10" url:"-"`
	EnableSamlPostBinding        bool            `json:"enableSamlPostBinding" url:"-"`
	DisableSamlAttributes        bool            `json:"disableSamlAttributes" url:"-"`
	EnableSamlAssertionSignature bool            `json:"enableSamlAssertionSignature" url:"-"`
	UseEmailAsSamlNameId         bool            `json:"useEmailAsSamlNameId" url:"-"`
	EnableWebAuthn               bool            `json:"enableWebAuthn" url:"-"`
	EnableLinkWithEmail          bool            `json:"enableLinkWithEmail" url:"-"`
	OrgChoiceMode                string          `json:"orgChoiceMode" url:"-"`
	SamlReplyUrl                 string          `json:"samlReplyUrl" url:"-"`
	Providers                    []*ProviderItem `json:"providers"`
	SigninMethods                []*SigninMethod `json:"signinMethods"`
	SignupItems                  []*SignupItem   `json:"signupItems"`
	SigninItems                  []*SigninItem   `json:"signinItems"`
	GrantTypes                   []string        `json:"grantTypes"`
	OrganizationObj              *Organization   `json:"organizationObj,omitempty" orm:"-"`
	CertPublicKey                string          `json:"certPublicKey,omitempty" orm:"-" url:"-"`
	Tags                         []string        `json:"tags"`
	SamlAttributes               []*SamlItem     `json:"samlAttributes"`
	SamlHashAlgorithm            string          `json:"samlHashAlgorithm" url:"-"`
	IsShared                     bool            `json:"isShared" url:"-"`
	IpRestriction                string          `json:"ipRestriction" url:"-"`

	// Platform marks an application the platform itself declares (init_data.json):
	// its own consoles and apps, never one a tenant registered. The seed stamps it on
	// every declared application at boot, and only a SuperAdmin may change it over
	// the API. It is what lets a signed-in person act through IAM with a bearer on
	// the platform's behalf — sending an invitation from the platform's own email
	// account, joining an org — which a tenant's application may not do with the
	// tokens its users hand it.
	Platform bool `json:"platform" url:"-"`

	// ClientId is the OAuth2/OIDC client identifier and the GLOBAL key every
	// confidential-client resolver authenticates against (store.GetApplicationByClientId,
	// the mint gates, Basic auth). It MUST be globally unique across ALL owners — a
	// collision would let one app shadow another at that key. This store persists each
	// entity as a JSON document in a shared table, so there is no per-field column to
	// carry a DB UNIQUE index; uniqueness is enforced at the write in
	// applications.Create/Update (ensureClientIdUnique), exactly as the (owner,name)
	// natural key is, and store.GetApplicationByClientId resolves admin-preferring as
	// defense-in-depth.
	ClientId             string     `json:"clientId"`
	ClientSecret         string     `json:"clientSecret" url:"-"`
	ClientCert           string     `json:"clientCert" url:"-"`
	RedirectUris         []string   `json:"redirectUris"`
	ForcedRedirectOrigin string     `json:"forcedRedirectOrigin" url:"-"`
	TokenFormat          string     `json:"tokenFormat" url:"-"`
	TokenSigningMethod   string     `json:"tokenSigningMethod" url:"-"`
	TokenFields          []string   `json:"tokenFields"`
	TokenAttributes      []*JwtItem `json:"tokenAttributes"`
	ExpireInHours        float64    `json:"expireInHours" url:"-"`
	RefreshExpireInHours float64    `json:"refreshExpireInHours" url:"-"`
	CookieExpireInHours  int64      `json:"cookieExpireInHours" url:"-"`
	SignupUrl            string     `json:"signupUrl" url:"-"`
	SigninUrl            string     `json:"signinUrl" url:"-"`
	ForgetUrl            string     `json:"forgetUrl" url:"-"`
	AffiliationUrl       string     `json:"affiliationUrl" url:"-"`
	IpWhitelist          string     `json:"ipWhitelist" url:"-"`
	TermsOfUse           string     `json:"termsOfUse" url:"-"`
	SignupHtml           string     `json:"signupHtml" url:"-"`
	SigninHtml           string     `json:"signinHtml" url:"-"`
	ThemeData            *ThemeData `json:"themeData"`
	FooterHtml           string     `json:"footerHtml" url:"-"`

	FormCss                 string `json:"formCss" url:"-"`
	FormCssMobile           string `json:"formCssMobile" url:"-"`
	FormOffset              int    `json:"formOffset" url:"-"`
	FormSideHtml            string `json:"formSideHtml" url:"-"`
	FormBackgroundUrl       string `json:"formBackgroundUrl" url:"-"`
	FormBackgroundUrlMobile string `json:"formBackgroundUrlMobile" url:"-"`

	FailedSigninLimit      int `json:"failedSigninLimit" url:"-"`
	FailedSigninFrozenTime int `json:"failedSigninFrozenTime" url:"-"`
	CodeResendTimeout      int `json:"codeResendTimeout" url:"-"`

	CustomScopes []*ScopeDescription `json:"customScopes"`

	Environment string `json:"environment" url:"-"`
	Project     string `json:"project" url:"-"`

	Domain       string   `json:"domain" url:"-"`
	OtherDomains []string `json:"otherDomains"`
	UpstreamHost string   `json:"upstreamHost" url:"-"`
	SslMode      string   `json:"sslMode" url:"-"`
	SslCert      string   `json:"sslCert" url:"-"`

	CertObj *Cert `json:"certObj,omitempty" orm:"-"`
}

// GetId returns the owner-scoped natural key "<owner>/<name>", the value used
// as this entity's orm id.
func (a *Application) GetId() string {
	return a.Owner + "/" + a.Name
}

// ServesAnyOrg reports whether this application admits a principal whose org is
// not its own. It is the ONE spelling of tenant isolation's exemption: the code
// mint, the password grant, impersonation, device approval and federation all
// read it.
//
// Both halves must hold. The application declares it (Spans), and the platform
// owns the row: its Owner is the reserved admin org (policy.AdminOrg), which only
// a SuperAdmin, the seed and the service-token upsert write. A row any other org
// owns serves that org alone whatever it declares, so a declaration that reached
// the store past the application write gate still mints nothing across tenants.
//
// An application of a reserved org serves that org alone, whatever it declares:
// a shared admin-org application would sign anybody in through the platform's
// own client, with the admin org as the token's owner.
func (a *Application) ServesAnyOrg() bool {
	return (a.Owner == policy.AdminOrg || a.Owner == "hanzo") && a.Spans() && !policy.IsReservedOrg(a.Organization)
}

// ErrUnconfined refuses an application of a reserved org that declares it
// serves other orgs.
var ErrUnconfined = errors.New("an application of a reserved organization serves that organization alone: it cannot be shared or offer an org choice")

// BeforeCreate refuses to store an unconfined application of a reserved org, or
// one declaring a scope whose name is not one scope-token (ScopeToken). An item
// with an empty name declares nothing, as every reader of Scopes takes it. The
// rules sit on the row, so the applications API, the operator upsert, dynamic
// registration and the seed all meet them.
func (a *Application) BeforeCreate() error {
	if a.Spans() && policy.IsReservedOrg(a.Organization) {
		return ErrUnconfined
	}
	for _, s := range a.Scopes {
		if s != nil && s.Name != "" && !ScopeToken(s.Name) {
			return fmt.Errorf("%w: %q", ErrScopeName, s.Name)
		}
	}
	return nil
}

// BeforeUpdate refuses the same on every update, a stored row included: such
// a row is written again only once it serves its own org alone and every scope
// it declares is one scope-token.
func (a *Application) BeforeUpdate(*Application) error {
	return a.BeforeCreate()
}

// Spans reports whether the application's own fields declare that it serves
// every organization: IsShared, or an org choice mode that offers a choice. It
// reads the declaration alone, whoever owns the row — the fact the application
// write gate decides on. Tenant isolation reads ServesAnyOrg.
//
// `OrgChoiceMode` names the org picker the signup page offers, and its
// vocabulary is "None" | "Select" | "Input" (plus our own "create"). "None" and
// "" say the same thing: this app offers NO org choice and is confined to its
// own tenant. A set, not a comparison, so the canonical "None" the admin console
// writes reads as confined exactly as the "" a never-edited application carries.
// Adding a mode means adding it here, where the reading of it is.
func (a *Application) Spans() bool {
	if a.IsShared {
		return true
	}
	switch a.OrgChoiceMode {
	case "", orgChoiceNone:
		return false
	}
	return true
}

// orgChoiceNone is the admin console's spelling of "offer no org picker" — the
// same statement as the empty string, which is what a never-edited application
// carries. Both must read as confined.
const orgChoiceNone = "None"

// TagDynamic marks an application a client registered for itself at the dynamic
// registration endpoint (RFC 7591). Nobody vetted it, so the authorization
// endpoint never answers it from a session and a grant never carries a scope it
// did not register.
const TagDynamic = "dynamic"

// Dynamic reports whether this application registered itself rather than being
// declared by an operator or created by a tenant.
func (a *Application) Dynamic() bool {
	for _, t := range a.Tags {
		if t == TagDynamic {
			return true
		}
	}
	return false
}

// IsRedirectUriValid reports whether redirectUri is one of the application's
// registered redirect URIs (RFC 6749 3.1.2.3). Match is exact string equality —
// never a host-suffix, substring, or regex match — so a trusted origin can never
// be leveraged to redeem another app's authorization code. New callbacks are
// added by registering the exact URI, nothing else.
//
// The ONE exception is the loopback interface, where RFC 8252 §7.3 requires the
// server to "allow any port": a native app binds an ephemeral port at runtime
// (hanzo/cli binds 127.0.0.1:0) and therefore CANNOT know its redirect_uri at
// registration time. Exact matching made that flow unsatisfiable — the
// provisioner registers the portless http://127.0.0.1/callback (see
// internal/provision, TypeCLI), the CLI sends http://127.0.0.1:51234/callback,
// authorize answered 400 invalid_redirect_uri, the browser never came back, and
// the CLI blocked on accept() forever. That hang was this comparison.
func (a *Application) IsRedirectUriValid(redirectUri string) bool {
	if redirectUri == "" {
		return false
	}
	for _, registered := range a.RedirectUris {
		if registered == "" {
			continue
		}
		if registered == redirectUri || loopbackPortAgnosticMatch(registered, redirectUri) {
			return true
		}
	}
	return false
}

// loopbackPortAgnosticMatch reports whether two http loopback URIs are identical
// once the port is ignored (RFC 8252 §7.3). Everything except the port must still
// match exactly — scheme, host, path, query and fragment — so this widens the
// registration only along the one axis the app cannot control.
//
// Matches loopback hosts (127.0.0.1, ::1, and localhost) when the application
// explicitly registered that same loopback host (r.Hostname() == q.Hostname()).
// Registering 127.0.0.1 alone does not widen to localhost, and registering
// localhost allows arbitrary dev/ephemeral ports on http://localhost:<port>/...
// (RFC 8252 §7.3 + RFC 6761 §6.3) while keeping scheme, host, path, query and
// fragment exact.
func loopbackPortAgnosticMatch(registered, requested string) bool {
	r, err := url.Parse(registered)
	if err != nil {
		return false
	}
	q, err := url.Parse(requested)
	if err != nil {
		return false
	}
	// Both sides must be loopback: a registered loopback URI must never be
	// satisfied by a remote host, and vice versa.
	if !isLoopbackHost(r) || !isLoopbackHost(q) {
		return false
	}
	return r.Hostname() == q.Hostname() &&
		r.EscapedPath() == q.EscapedPath() &&
		r.RawQuery == q.RawQuery &&
		r.Fragment == q.Fragment
}

// isLoopbackHost reports whether u is an http URI whose host is a loopback
// address (127.0.0.1, ::1, or localhost). http (not https) because a loopback
// listener has no usable certificate.
func isLoopbackHost(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	switch u.Hostname() {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// Proves reports whether secret proves this registration. One with no secret is
// public and has nothing to prove; one with a secret is proved by that secret
// alone, compared in constant time. What a caller may do once proved, or once
// identified without proof, is the endpoint's question, not this one.
func (a *Application) Proves(secret string) bool {
	return a.ClientSecret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(a.ClientSecret)) == 1
}

// Attended reports whether every grant through this application needs a person
// present: a credential proved in the sign-in that asks for it, never a session
// that already exists.
//
// It holds for every application of a reserved org (secret or not) and for any
// application that keeps no sign-in session (EnableSigninSession off).
func (a *Application) Attended() bool {
	return policy.IsReservedOrg(a.Organization) || !a.EnableSigninSession
}

// IsPasswordEnabled reports whether password sign-in is available: the explicit
// EnablePassword flag when no per-method list is configured, otherwise the
// presence of a "Password" method in SigninMethods.
func (a *Application) IsPasswordEnabled() bool {
	if len(a.SigninMethods) == 0 {
		return a.EnablePassword
	}
	for _, m := range a.SigninMethods {
		if m.Name == "Password" {
			return true
		}
	}
	return false
}

// CheckSigninUrl judges a SigninUrl a deployment declares: empty (the issuer), or an
// absolute https URL naming a host, with no userinfo. Whether IAM prints its origin
// is the operator's to say (IAM_FEDERATION_ORIGIN_MAP); this only keeps a value that
// could never be an address out of the row.
func CheckSigninUrl(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%q is not an absolute https URL", raw)
	}
	return nil
}
