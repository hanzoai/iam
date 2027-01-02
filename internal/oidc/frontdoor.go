// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Native JSON endpoints the @hanzo/iam SDK + hanzo.id portal call: the login
// UI descriptors (auth/application, auth/methods), the account read (account),
// account creation (signup), and OTP send (verification-codes). Login itself is
// routeLogin; the OIDC/OAuth surface is Route. The verb-noun spellings four of
// these once had are in canonical.go, still reachable and taught nowhere.
const PathAuthMethods = "/v1/iam/auth/methods"

// routeFrontDoor registers the native endpoints the hosted hanzo.id portal
// and the @hanzo/iam SDK call, on the PUBLIC group r. Each handler RESOLVES the
// caller itself (callerOf: session cookie first, then bearer) and SELF-SCOPES to
// that caller, so — like the rest of this group — they are reachable without a
// Guard-verified bearer yet never act on anyone but the resolved caller.
func routeFrontDoor(r *zip.Group, db orm.DB) {
	r = r.Group("")
	// The two login-screen descriptors are TYPED ops. Their whole input is a client
	// id off the query string and their answer is this envelope, so nothing about
	// them needed a raw handler — and a raw handler is what kept them out of the
	// schema, the MCP tool list, the CLI and every generated SDK. Registered on the
	// PUBLIC group, which carries no op-invoke authorizer, so typing them changes
	// what they PUBLISH and nothing about who may call them.
	//
	// An op that can answer [Unavailable] declares the header it carries.
	later := zip.WithResponseHeader("Retry-After")
	publicCache := zip.WithResponseHeader("Retry-After", "Cache-Control", "ETag")
	// The older spelling of the first is the SAME op at its legacy address, so one
	// function decides both answers and they cannot drift.
	r.Get(PathAuthApplication, getAppLogin(db),
		zip.WithStatus(200, 304, 400, 503), publicCache, zip.WithTags("auth"))
	r.Get(PathAuthMethods, authMethods(db),
		zip.WithStatus(200, 304, 400, 503), publicCache, zip.WithTags("auth"))
	// Whether an account holds an address, asked before the screen asks for a
	// credential: identifier-first sign-in (identifier.go).
	r.Post(PathAuthIdentifier, authIdentifier(db),
		zip.WithStatus(200, 400, 429), zip.WithTags("auth"))
	// The account read is anonymous-safe (returns {status:"error"} unauthenticated)
	// and a security contract — the gateway admin-guard reads its `owner`.
	r.Raw(http.MethodGet, PathAccount, getAccount(db))
	// Everyone signed in on the browser, for the account chooser. Cookie only.
	r.Raw(http.MethodGet, PathAccounts, getAccounts(db))
	// The write half: which of them is current — the account menu's switch.
	r.Raw(http.MethodPut, PathAccounts, putAccounts(db))
	// The write half of the same noun: a person's own profile, a fixed set of
	// display fields, self-scoped like the password and consent writes beside it.
	r.Put(PathAccount, putAccountHandler(db),
		zip.WithStatus(200, 400, 403, 503), later, zip.WithTags("auth"))
	// Account creation + email/phone OTP send. signup is JSON; the OTP send is
	// multipart/form-data (HIP-0111 §4 invariant), read via fiber's FormValue.
	r.Raw(http.MethodPost, PathSignup, signupHandler(db))
	r.Raw(http.MethodPost, PathVerificationCodes, sendVerificationCode(db))

	// The session/identity endpoints the console drives once a user is signed in:
	// signin (the code→session exchange), whoami (lightweight identity), onboard
	// (first-run org creation + move), preferences (self, shallow-merge), and
	// linked-accounts (the caller's linked identities).
	r.Raw(http.MethodPost, PathSignin, signinHandler(db))
	r.Raw(http.MethodGet, PathWhoami, whoamiHandler(db))
	r.Raw(http.MethodPost, PathOnboard, onboardHandler(db))
	// Service-token admin provision: the ONE atomic op the cloud onboarding
	// orchestrator calls (on behalf of a named user) instead of a create-org +
	// move-user pair. Self-authenticates via the unified service token.
	r.Raw(http.MethodPost, PathProvision, provisionServiceHandler(db))
	r.Raw(http.MethodPost, PathPreferences, updatePreferencesHandler(db))
	// The ONE place a person's own password is written — a rotation proved by the
	// password being replaced, and a recovery proved by a code delivered to the
	// account's own address. Self-scoped like consent below it; it mints nothing, so a
	// reset is followed by an ordinary sign-in.
	r.Put(PathPassword, putPasswordHandler(db),
		zip.WithStatus(200, 400, 403, 500, 503, 504), later, zip.WithTags("auth"))
	// The one self-service write of a sign-in address: added, never replaced, and
	// only once a code sent to it proved it. Self-scoped like the password above.
	r.Put(PathAddress, putAddressHandler(db),
		zip.WithStatus(200, 400, 403, 409, 503), later, zip.WithTags("auth"))
	// A platform operator stepping into an organization, and back out. Both
	// re-scope the credential the caller presents and neither reads one, so they
	// self-authenticate on that token exactly as the minters above do.
	r.Post(PathAssume, assumeHandler(db),
		zip.WithStatus(200, 400, 401, 403, 404, 503), later, zip.WithTags("auth"))
	r.Post(PathRelease, releaseHandler(db),
		zip.WithStatus(200, 400, 401, 403, 503), later, zip.WithTags("auth"))
	// A platform operator founding the org of an account that never reached it.
	// It authenticates on the operator's own bearer like assume.
	r.Post(PathCharter, charterHandler(db),
		zip.WithStatus(200, 400, 401, 403, 404, 409, 503), later, zip.WithTags("auth"))
	// A SuperAdmin signing in AS a person, for support. It answers a login_hint,
	// not a token, and authenticates on the operator's own bearer like assume.
	r.Post(PathImpersonate, impersonateHandler(db),
		zip.WithStatus(200, 400, 401, 403, 404, 503), later, zip.WithTags("auth"))
	// Account-canonical data-sharing consent (insights + opt-in training) — the ONE
	// source of truth the hanzo.id signup, the browser extension, and hanzo.ai share.
	r.Raw(http.MethodGet, PathConsent, getConsentHandler(db))
	r.Raw(http.MethodPut, PathConsent, putConsentHandler(db))
	r.Put(PathTerms, putTermsHandler(db),
		zip.WithStatus(200, 400, 403, 503), later, zip.WithTags("auth"))
	r.Raw(http.MethodGet, PathLinkedAccounts, linkedAccountsHandler(db))
	r.Post(PathInvitationsAccept, acceptInvitation(db),
		zip.WithStatus(200, 400, 403, 429, 502, 503), later, zip.WithTags("auth"))
}

// getAppLogin returns everything a login screen needs to draw itself for one
// application: its branding, and each sign-in method it offers with the provider
// details that method needs.
//
// The client secret is masked. Read before anyone has signed in, so it carries
// only what is safe for a browser to see.
func getAppLogin(db orm.DB) zip.TypedHandler[screen, zip.Verbatim[httpx.Answer]] {
	return func(ctx context.Context, in *screen) (*zip.Verbatim[httpx.Answer], error) {
		if in.ResponseType != "" && in.ResponseType != "code" {
			return verbatimAnswer(httpx.Bad(400, "response_type is required (must be code)", ""))
		}
		if in.ClientId == "" {
			return verbatimAnswer(httpx.Bad(400, "clientId is required", ""))
		}
		app, err := store.GetApplicationByClientId(ctx, db, in.ClientId)
		if err != nil {
			return verbatimAnswer(answerUnread("client", err))
		}
		if app == nil {
			return verbatimAnswer(httpx.Bad(400, "the application does not exist", ""))
		}
		if err := store.EnrichProviders(ctx, db, app); err != nil {
			return verbatimAnswer(answerUnread("provider", err))
		}
		return cachedPublicAnswer(loginView(app), in.IfNoneMatch)
	}
}

// authMethods returns the sign-in methods one application actually has switched
// on, so a login screen can render the right buttons for it without you
// hard-coding a list that drifts the moment you add a provider.
//
// Public by design: it is read before anyone has signed in, and it exposes only
// which methods exist, never their credentials.
func authMethods(db orm.DB) zip.TypedHandler[offer, zip.Verbatim[httpx.Answer]] {
	return func(ctx context.Context, in *offer) (*zip.Verbatim[httpx.Answer], error) {
		if in.ClientId == "" {
			return verbatimAnswer(httpx.Bad(400, "clientId is required", ""))
		}
		app, err := store.GetApplicationByClientId(ctx, db, in.ClientId)
		if err != nil {
			return verbatimAnswer(answerUnread("client", err))
		}
		if app == nil {
			return verbatimAnswer(httpx.Bad(400, "the application does not exist", ""))
		}
		if err := store.EnrichProviders(ctx, db, app); err != nil {
			return verbatimAnswer(answerUnread("provider", err))
		}

		oauth := []map[string]string{}
		if federationOrgAllowed(app) {
			for _, it := range app.Providers {
				if it == nil || it.Provider == nil || !it.CanSignIn {
					continue
				}
				if !offerable(it.Provider) {
					continue // hidden until real creds land — never a dead-end button
				}
				if strings.EqualFold(it.Provider.Category, "oauth") {
					oauth = append(oauth, map[string]string{
						"name": it.Name,
						"type": it.Provider.Type,
						"logo": it.Provider.CustomLogo,
					})
				}
			}
		}

		// Wallet sign-in is a capability of THIS BINARY, not of an application's
		// provider list, so it is asked of the package that serves it. It used to
		// be read off a linked provider of category "web3" — the seeded
		// Web3Onboard row, whose clientId is the unexpanded literal
		// `${IAM_WEB3_CLIENT_ID}` and which names a third-party library this build
		// does not import. So every login screen reported web3:false while
		// /v1/iam/web3/nonce answered on seven chain families, and the flag tracked
		// a row that governed nothing.
		//
		// The chain list is the SAME one the nonce/verify endpoints gate on, so a
		// screen cannot offer a chain the endpoint refuses.
		names := schema.WalletChains()
		return cachedPublicAnswer(map[string]any{
			"password": app.EnablePassword,
			"code":     sendsCodes(app),
			// The switch alone, because both halves now hold for every build: the
			// assertion ceremony is compiled in (webauthn.go), so a server that
			// serves this descriptor can always challenge a passkey. What remains
			// variable is only whether the organization wants one.
			"webauthn": app.EnableWebAuthn,
			"web3":     len(names) > 0,
			// The families a wallet may sign in with, so a screen can render the
			// right options instead of hardcoding a list that drifts from the
			// verifier. Additive: `web3` stays the boolean every client reads.
			"web3Chains": names,
			// A signed-in person can add an email address or a phone number to their
			// account (PUT /v1/iam/address) exactly when a code can be sent to it: the
			// route proves the address with one, so the flag is the sender's, and a
			// screen draws the form only where it can finish.
			"address": otp.DeliveryConfigured(),
			"oauth":   oauth,
			"signup":  app.EnableSignUp,
		}, in.IfNoneMatch)
	}
}

const publicDescriptorCacheControl = "public, max-age=15, stale-while-revalidate=60"

func verbatimAnswer(a *httpx.Answer) (*zip.Verbatim[httpx.Answer], error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return &zip.Verbatim[httpx.Answer]{
		Body: zip.Body{
			Type:   "application/json; charset=utf-8",
			Bytes:  raw,
			Status: a.StatusCode(),
			Header: a.ResponseHeaders(),
		},
	}, nil
}

func cachedPublicAnswer(data any, ifNoneMatch string) (*zip.Verbatim[httpx.Answer], error) {
	raw, err := json.Marshal(httpx.Good(data))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdrs := map[string]string{
		"Cache-Control": publicDescriptorCacheControl,
		"ETag":          etag,
	}
	if etagMatches(ifNoneMatch, etag) {
		return &zip.Verbatim[httpx.Answer]{
			Body: zip.Body{
				Status: http.StatusNotModified,
				Header: hdrs,
			},
		}, nil
	}
	return &zip.Verbatim[httpx.Answer]{
		Body: zip.Body{
			Type:   "application/json; charset=utf-8",
			Bytes:  raw,
			Status: http.StatusOK,
			Header: hdrs,
		},
	}, nil
}

// etagMatches implements RFC 9110 §13.1.2 weak/strong If-None-Match matching.
func etagMatches(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" || tag == etag || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

// screen is what a login screen names when it asks how to draw itself: the
// application, and the OAuth response type it intends to use.
type screen struct {
	// ClientId is the application's OAuth client id — the one field that selects
	// which login screen this is.
	ClientId string `json:"clientId"`
	// ResponseType is the OAuth response type the screen will ask for. Only "code"
	// is served; anything else is refused here rather than at the authorize leg,
	// where the person has already typed a password.
	ResponseType string `json:"responseType"`
	IfNoneMatch  string `json:"-" header:"If-None-Match"`
}

// offer is the application whose enabled sign-in methods are being asked for.
type offer struct {
	// ClientId is the application's OAuth client id.
	ClientId    string `json:"clientId"`
	IfNoneMatch string `json:"-" header:"If-None-Match"`
}

// offerable reports whether a provider can actually COMPLETE a sign-in, which is
// the only honest reason to draw a button for it. A method fails that in two
// independent ways, and checking only the first is what put dead buttons on the
// login screen:
//
//   - NO REAL CREDENTIAL — a placeholder client id, never filled in.
//   - NO DIALECT THAT CAN DRIVE IT. idpKind is the ONE authority for "can we
//     federate this?", and it is what the authorize leg already consults. GitLab
//     is the live example: a real-looking client id passes the credential check,
//     so the button rendered, and then beginFederation refused it with "provider
//     is not a supported federation type". The button existed only to fail.
//
// Both callers now ask THIS question — the login screen and the authorize leg —
// so what is offered and what is driveable can no longer disagree. Give GitLab an
// issuerUrl and it becomes a real OIDC provider here and its button returns, with
// nothing else to change.
//
// Web3 is exempt from the dialect check because it never reaches the federation
// broker at all: it is native challenge/response with no OAuth client.
//
// Apple asks one thing more. Its client secret is minted per exchange from the
// provider's own key, so a client id alone cannot finish: the Team ID, the Key ID
// and a .p8 that parses must all be there (appleKey).
func offerable(p *schema.Provider) bool {
	if p == nil {
		return false
	}
	// Web3 is native challenge/response — no OAuth client to configure.
	if strings.EqualFold(p.Category, "Web3") {
		return true
	}
	if idpKind(p) == "" {
		return false
	}
	id := strings.ToLower(strings.TrimSpace(p.ClientId))
	if id == "" {
		return false
	}
	if strings.Contains(id, "placeholder") ||
		strings.HasPrefix(id, "your-") ||
		strings.HasPrefix(id, "xxx") ||
		strings.Contains(id, "change") {
		return false
	}
	if idpKind(p) == "apple" {
		_, err := appleKey(p)
		return err == nil
	}
	return true
}

// sendsCodes reports whether a one-time code can reach a person through app. The
// app switch says the org WANTS email/SMS codes; otp.DeliveryConfigured says this
// process can send one. Both must hold, or a screen shows a method that ends in a
// person waiting for a message nobody sent — and a rule that counts on a code
// (signup proving its address, code sign-in, the last-credential check) counts on
// one nobody can receive. Every one of them asks this, so none can disagree.
func sendsCodes(app *schema.Application) bool {
	return app != nil && app.EnableCodeSignin && otp.DeliveryConfigured()
}

// loginView returns what a login screen may see of an application: no secrets,
// and no sign-in method that cannot complete.
//
// Both halves are here because this response IS the login screen's source of
// truth — the SDK calls it "the canonical source of truth for which methods
// exist" — so a provider present here is a button rendered. It previously
// answered with EVERY provider while /v1/iam/auth/methods answered with the
// offerable ones: two endpoints, two answers to one question, and the browser
// read the unfiltered one. Filtering here is what makes them agree.
func loginView(app *schema.Application) *schema.Application {
	if app == nil {
		return nil
	}
	view := *app
	view.ClientSecret = ""
	// Same rule as the provider list below: this response IS the login screen's
	// source of truth, so a switch left on for a method the server cannot perform
	// would draw the button anyway. The org's stored setting is untouched — only
	// what the browser is told.
	view.EnableCodeSignin = sendsCodes(app)
	canFederate := federationOrgAllowed(app)
	kept := make([]*schema.ProviderItem, 0, len(view.Providers))
	for _, it := range view.Providers {
		if it == nil || it.Provider == nil || !offerable(it.Provider) {
			continue
		}
		// Reserved-org and unauthorized-org apps refuse beginFederation, so never
		// hand the login screen federated OAuth buttons that can only fail.
		if !strings.EqualFold(it.Provider.Category, "Web3") && !canFederate {
			continue
		}
		p := *it.Provider
		p.ClientSecret = ""
		p.ClientSecret2 = ""
		item := *it
		item.Provider = &p
		kept = append(kept, &item)
	}
	view.Providers = kept
	return &view
}
