// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The credential login endpoint: POST /v1/iam/login. The @hanzo/iam SDK +
// hanzo.id portal post here with the app/org + username/password (+ the PKCE
// authorize params when type=code). On success with type=code we mint a
// PKCE-bound authorization code and return it in the Response envelope; the SDK
// then exchanges it at /v1/iam/oauth/token. Login by EMAIL or USERNAME.
//
// This is the interactive-flow counterpart to the token endpoint: login mints
// the code, /token redeems it. Password verification is bcrypt (constant-time),
// never plaintext, and the hash never crosses a response.

// PathLogin is the canonical credential-login endpoint.
const PathLogin = "/v1/iam/login"

// loginForm is the request body the SDK/portal posts.
type loginForm struct {
	Application  string `json:"application"`
	Organization string `json:"organization"`
	Username     string `json:"username"` // email OR username
	Password     string `json:"password"`
	// Code is a one-time code delivered to the identifier in Username, offered
	// INSTEAD of Password. Present means "sign me in with this code"; the two are
	// alternatives and a request carrying a code never reaches the password check.
	Code string `json:"code"`
	// Create, with Terms and AUP, asks this endpoint to make the account an
	// address does not yet have, on the strength of the live Code that proved the
	// address (code_signup.go). Terms and AUP are the versions the person accepted.
	Create bool   `json:"create"`
	Terms  string `json:"terms"`
	AUP    string `json:"aup"`
	Type   string `json:"type"` // "code" (PKCE authorize) | "device" (RFC 8628 approval) | "login" (bare session)

	// UserCode is the RFC 8628 code the device displays, transcribed by the human
	// approving it (type=device).
	UserCode string `json:"userCode"`
	// Deny refuses the device authorization instead of approving it (denyDevice).
	// The verb "device_deny" is the refusal; the flag is read too, on type "device",
	// because the approval page once sent `deny:true` beside it and a tab or a cached
	// bundle still does. A body that says deny anywhere is a refusal and never an
	// approval: ambiguity fails to the side that signs nobody in.
	Deny bool `json:"deny"`

	// PKCE authorize passthrough (present when type=code).
	ClientId            string `json:"clientId"`
	RedirectUri         string `json:"redirectUri"`
	State               string `json:"state"`
	Scope               string `json:"scope"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"codeChallenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod"`
	Resource            string `json:"resource"`
	// Prompt is the authorize request's OIDC `prompt`, and LoginHint the account it
	// is for — the subject a page's account chooser picked, or the client's own
	// login_hint. Both are read only by the session branch: a request that asked for
	// a fresh credential (login) or for the person to choose (select_account) is
	// never answered from a session nobody named.
	Prompt    string `json:"prompt"`
	LoginHint string `json:"loginHint"`

	// The second factor (present on the finishing request). Challenge names the
	// outstanding ceremony; a browser returns it in the cookie the gate set and
	// leaves this empty.
	MfaType           string `json:"mfaType"`
	Passcode          string `json:"passcode"`
	RecoveryCode      string `json:"recoveryCode"`
	EnableMfaRemember bool   `json:"enableMfaRemember"`
	Challenge         string `json:"challenge"`
	// Resend asks for the open challenge's delivered code to be sent again — over
	// MfaType when that names a delivered factor on offer, else over the factor the
	// gate chose. It answers nothing: the challenge stays open, no factor is proven,
	// and the reply is the same NextMfa the gate first gave, so the screen can stay
	// where it is.
	Resend bool `json:"resend"`
}

// typeDeviceDeny is the login verb that refuses a device authorization. It is a
// verb of its own and never a flag on "device": a server that does not know a verb
// refuses the request (nothing is signed in), where one that does not know a flag
// approves.
const typeDeviceDeny = "device_deny"

// routeLogin registers POST /v1/iam/login.
func routeLogin(r *zip.Group, db orm.DB) {
	r.Raw(http.MethodPost, PathLogin, loginHandler(db))
}

// loginHandler signs a person in with the credential they typed, and — when the
// request is part of an OAuth flow — hands back the one-time code that finishes
// it. A second factor, if the account has one, is asked for and required here.
//
// The password is compared against a stored one-way hash and is never logged,
// echoed or stored as typed.
func loginHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		var f loginForm
		if err := c.Bind(&f); err != nil {
			return httpx.Err(c, "invalid request body")
		}
		adoptQuery(c, &f)
		f.Code = strings.TrimSpace(f.Code)
		if f.Type == typeDeviceDeny {
			f.Type, f.Deny = "device", true
		}
		ctx := c.Context()

		// A post carrying no fresh credential but naming an outstanding challenge is
		// the SECOND half of a sign-in this endpoint already gated: the second-factor
		// answer. The principal comes from the challenge, never from the body.
		if f.Username == "" && f.Password == "" {
			if id := ReadChallenge(c, f.Challenge); id != "" {
				if f.Resend {
					if forgedSend(c, f.Challenge) {
						return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
					}
					return resendMfa(c, db, id, f.MfaType)
				}
				return finishChallenge(c, db, id, f)
			}
			// SINGLE SIGN-ON. A code request carrying no credential but a LIVE session
			// THIS IdP issued is a user who is already signed in asking for a grant to
			// the next app. Re-typing the password would prove nothing new: the session
			// cookie is tamper-evident (HMAC over the platform signing key), carries its
			// own expiry, and its sid is checked against the Session row on every
			// resolve, so it is revocable — and it only ever exists downstream of the
			// full gate, second factor included, because loginGrant is what sets it.
			//
			// Without this every app bounced a signed-in person to a credential form:
			// the portal's own launcher tiles landed on a login wall, which reads as
			// "the link is dead" because the browser ends up back on the IdP.
			//
			// It grants NOTHING extra. The mint runs through loginGrant — the ONE
			// minting tail — so the reserved-org gate, the app-org tenant gate, the
			// exact redirect_uri match and the public-client PKCE requirement are the
			// same checks, in the same order, as a password post; only the proof of
			// identity differs. The row is re-read so an account forbidden or deleted
			// since sign-in is refused rather than riding its old session.
			//
			// type=device rides this too, and must: the approval page posts NO
			// credential (the human is already signed in — that is the whole point of
			// approving on a phone), so excluding it here dropped every approval
			// through to the credential check below and answered "organization,
			// username and password are required". The RFC 8628 flow could not
			// complete at all; `hanzo login` hung at "Waiting for approval…" forever.
			//
			// This does not weaken the "deliberate act" the exclusion was protecting.
			// The deliberate act is the human opening the verification URI and
			// transcribing the user_code their own device shows — approveDevice binds
			// the approver's proven identity onto exactly that pending code, and a code
			// nobody typed approves nothing. What the exclusion actually required was a
			// full password re-entry from someone already authenticated, which no
			// device flow asks for and which this page never sends.
			//
			// READ THIS BRANCH AS: a page that can both send the cookie and read the
			// answer takes the account over. It mints a spendable authorization code
			// from ambient authority alone, so the ONLY thing standing between it and
			// any page a signed-in user visits is who may read a credentialed
			// cross-origin answer here.
			//
			// internal/cors is where that is decided, and it decides it by EXACT
			// origin: this path is open to a browser, and credentialed to the exact
			// first-party console origins in IAM_SESSION_ORIGINS — never to a suffix,
			// never to the redirect_uri-derived allowlist a tenant can write into.
			//
			// That guarantee is this process's alone. A reverse proxy that appends
			// Access-Control-Allow-Origin ahead of us overrides it, and one on the
			// hanzo.ai and hanzo.id zones did: it reflected *.hanzo.ai — SAME-SITE
			// with the IdP host, so SameSite=Lax does not withhold the cookie — with
			// Access-Control-Allow-Credentials: true. Any page on a hanzo.ai
			// subdomain could reach this branch. Narrowing an edge rule is therefore
			// part of this branch's threat model, not an unrelated concern.
			//
			// And a page that only SENDS the cookie needs no answer at all to approve a
			// device: the approval is the whole attack. A form posted from any page on
			// the identity host's site carries the Lax cookie, so the cookie is spent
			// here only on a request no other page could have sent (sessions.Writer):
			// from the issuer's own pages, as JSON. Anything else is refused 403 before
			// the session is read.
			if f.Type == "code" || f.Type == "device" {
				sc, err := sessions.Writer(ctx, c.Fiber(), db)
				if err != nil && !errors.Is(err, sessions.ErrForgeable) {
					return httpx.Write(c, answerUnread("session", err))
				}
				if err != nil {
					return httpx.Fail(c, http.StatusForbidden, err.Error(), "")
				}
				if sc != nil {
					if f.Type == "device" {
						// The approval is for the account the page showed: the one its
						// loginHint names, else the current one. A hint naming nobody
						// signed in here approves nothing, so an account switched in
						// another tab between showing and approving is not the one bound.
						user := sessionUser(ctx, db, sc)
						if f.LoginHint != "" {
							if _, user, _, err = signedIn(c, db, nil, f.LoginHint, ""); err != nil {
								return httpx.Write(c, answerUnread("session", err))
							}
						}
						if user != nil {
							if needs, err := sessionNeedsEnroll(ctx, db, user); err != nil || needs {
								return httpx.ErrCode(c, "two-factor authentication must be set up before signing in", CodeLoginRequired)
							}
							return resumeGrant(c, db, user, f)
						}
						return httpx.ErrCode(c, "please sign in first", CodeLoginRequired)
					}
					app, err := ResolveApp(ctx, db, f.ClientId, f.Application)
					if err != nil {
						return httpx.Err(c, err.Error())
					}
					// A dynamically registered client or an attended application (any
					// reserved-org app, or one with enableSigninSession off) is never
					// answered from a session, here or at authorize.
					if app != nil && (app.Dynamic() || app.Attended()) {
						return httpx.ErrCode(c, "sign in again to continue", CodeLoginRequired)
					}
					// The authorize request's own instructions hold here as they do at
					// authorize: prompt=login is owed a fresh credential, so no session
					// answers it; prompt=select_account is owed the person's choice, so
					// only a session the page names (loginHint) answers it; max_age is
					// owed a sign-in that recent; and with several people signed in here
					// and none named, nobody is picked. What authorize recorded counts
					// whether or not the page forwarded it (demand.go).
					p := parsePrompt(f.Prompt)
					d, err := demandOf(db, demandKey(f.ClientId, f.RedirectUri, f.State, f.CodeChallenge))
					if err != nil {
						return httpx.Fail(c, http.StatusInternalServerError, "server_error", "")
					}
					if p.login {
						return httpx.ErrCode(c, "sign in again to continue", CodeLoginRequired)
					}
					if (p.selectAccount || d.Choose) && f.LoginHint == "" {
						return httpx.ErrCode(c, "choose an account to continue", CodeAccountSelectionRequired)
					}
					chosen, user, many, err := signedIn(c, db, app, f.LoginHint, "")
					if err != nil {
						return httpx.Write(c, answerUnread("session", err))
					}
					if many {
						return httpx.ErrCode(c, "choose an account to continue", CodeAccountSelectionRequired)
					}
					if user != nil && !d.met(chosen.AuthTime, f.LoginHint != "") {
						return httpx.ErrCode(c, "sign in again to continue", CodeLoginRequired)
					}
					if user != nil {
						if needs, err := sessionNeedsEnroll(ctx, db, user); err != nil || needs {
							return httpx.ErrCode(c, "two-factor authentication must be set up before signing in", CodeLoginRequired)
						}
						return resumeGrant(c, db, user, f)
					}
					return httpx.ErrCode(c, "please sign in first", CodeLoginRequired)
				}
				// No session, and this flow has no credential to fall back on: the
				// approval page posts none, by design. Falling through told the human
				// "organization, username and password are required" — naming three
				// fields that page does not have and will never show them — so the
				// only reading was that their credential was wrong, when what was
				// missing was a sign-in on this browser. Say the thing they can act on.
				//
				// The prose differs per flow (only one of them is a device) but the
				// REASON is one value: CodeLoginRequired is what the page routes on to
				// show a sign-in form and return here with the user_code intact. A
				// caller that had to branch on the sentence would break the first time
				// the sentence was reworded.
				msg := "please sign in first"
				if f.Type == "device" {
					msg = "please sign in first, then approve the device"
				}
				return httpx.ErrCode(c, msg, CodeLoginRequired)
			}
		}

		// One credential is required, not specifically a password: a code stands in
		// its place. Spelling this as "password == ''" refused every code sign-in
		// here, before the arm that knows how to read one.
		if f.Organization == "" || f.Username == "" || (f.Password == "" && f.Code == "") {
			return httpx.Err(c, "organization, username and password are required")
		}

		if ok, err := beginThrough(c, db, f); err != nil {
			return httpx.Write(c, answerUnread("client", err))
		} else if !ok {
			return httpx.Err(c, OnlyCode)
		}
		members, err := servesMembers(ctx, db, f)
		if err != nil {
			return httpx.Write(c, answerUnread("client", err))
		}
		user, err := resolveLoginUser(ctx, db, f.Organization, f.Username, members)
		if err != nil {
			// NEVER the resolver's own words. This is an UNAUTHENTICATED endpoint and
			// nothing has been proven about the caller yet, so anything specific
			// here is an account-existence oracle: "matches more than one account"
			// tells a stranger that the address they typed is real, and which
			// addresses are worth attacking. An ambiguous identifier is answered
			// with the SAME opaque refusal a wrong password gets — the refusal this
			// endpoint already spent care making indistinguishable from "no such
			// user". The operator still learns everything from the server log; the
			// caller learns only that the credential did not work.
			if errors.Is(err, store.ErrEmailAmbiguous) || errors.Is(err, store.ErrPhoneAmbiguous) || errors.Is(err, store.ErrMemberAmbiguous) {
				return httpx.Err(c, "the username or password is incorrect")
			}
			return httpx.Write(c, answerUnread("account", err))
		}

		// A code in place of a password: the SAME endpoint, one arm further in. Sign-in
		// by email or SMS proves possession of an address the account already
		// holds, which is one factor exactly as a password is, so it joins here
		// rather than at a second endpoint — the MFA gate, the device approval and
		// the PKCE tail below are then true of it by construction instead of by a
		// second implementation that has to be kept in step.
		if f.Code != "" {
			if user == nil {
				return codeSignup(c, db, f)
			}
			ok, err := codeLogin(ctx, db, f, user)
			if err != nil {
				return httpx.Err(c, err.Error())
			}
			if !ok {
				return httpx.Err(c, "the code is incorrect or has expired")
			}
			// The code proved the channel it arrived on, so the gate is told WHICH
			// factor is already satisfied and offers a different one — an email code
			// is never answered by demanding a second email code.
			return afterFirstFactor(c, db, user, f, verificationChannel(f.Username))
		}
		// The hash algorithm is a property of the ROW, not a constant: use the
		// user's PasswordType, falling back to the organization's (v1's
		// object/check.go contract). Every live v1 row is argon2id — a bcrypt-only
		// verify would fail every real login at cutover.
		// The row's own org supplies the fallback type: a member reached through a
		// shared app lives elsewhere, and so does an account reached by the address
		// it registered with.
		pwOrg := f.Organization
		if user != nil && user.Owner != "" {
			pwOrg = user.Owner
		}
		orgPasswordType, err := loginOrgPasswordType(ctx, db, pwOrg)
		if err != nil {
			return httpx.Write(c, answerUnread("organization", err))
		}
		// Verify through the ONE lockout-enforcing choke point (F-D1) — users.Authenticate,
		// shared with the ROPC grant, the registry token endpoint, and the LDAP-bind seam.
		// One opaque failure for "no such user" and "wrong password" — no oracle that
		// reveals whether the account exists — and a distinct lockout refusal after a run
		// of wrong passwords.
		ok, locked, err := users.Authenticate(ctx, db, user, f.Password, orgPasswordType, nowFunc())
		if err != nil {
			return httpx.Write(c, answerUnread("account", err))
		}
		if locked {
			return httpx.Err(c, "too many failed attempts; the account is temporarily locked")
		}
		if !ok {
			return httpx.Err(c, "the username or password is incorrect")
		}

		// The password proves none of the offerable second factors, so the gate is
		// told "" and may ask for any of them.
		return afterFirstFactor(c, db, user, f, "")
	}
}

// afterFirstFactor runs everything owed between "this is the user" and the grant.
// The gate holds the sign-in when a second factor is outstanding — before ANY
// token or device approval — and answers the request itself; false means nothing
// more is owed.
//
// proven names the factor the FIRST credential already satisfied, so the gate can
// exclude it (mfa_gate.allowList drops the matching factor): a password proves
// none and passes "", while an emailed or texted code proves that channel and must
// not be answered by demanding the same channel again. Both credential arms end
// here so the rules between proof and grant are stated once and cannot drift into
// being true of one arm and false of the other.
func afterFirstFactor(c *zip.Ctx, db orm.DB, user *schema.User, f loginForm, proven string) error {
	ctx := c.Context()
	// A machine signs in as an application or presents its key; it holds no
	// session. Refused after the proof, with the words a wrong password draws, so
	// the answer tells no one without the credential that the account is a machine.
	if user.Machine() {
		return httpx.Err(c, "the username or password is incorrect")
	}
	org, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err = Unanswered("organization", err); IsUnanswered(err) {
		return httpx.Write(c, answerUnread("organization", err))
	}
	if err != nil {
		return httpx.Err(c, err.Error())
	}
	if proven != "" && purposeOf(c) != "" {
		owes, err := OwesSetup(ctx, db, user, org)
		if err != nil {
			return httpx.Write(c, Unavailable())
		}
		if owes {
			return httpx.ErrCode(c, ErrSetup, CodeLoginRequired)
		}
	}
	gated, err := gateWithLogin(c, db, user, org, proven, &f)
	if IsUnanswered(err) {
		return httpx.Write(c, Unavailable())
	}
	if err != nil {
		return httpx.Err(c, err.Error())
	}
	if gated {
		return nil
	}
	return loginGrant(c, db, user, f)
}

// sessionNeedsEnroll reports whether an account holding a pre-existing browser
// session is missing mandatory 2FA or flagged for password update and must
// re-authenticate interactively.
func sessionNeedsEnroll(ctx context.Context, db orm.DB, user *schema.User) (bool, error) {
	if user != nil && user.NeedUpdatePassword {
		return true, nil
	}
	org, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err != nil {
		return true, err
	}
	return factor.NeedsEnroll(ctx, db, org, user)
}

// verificationChannel names the factor a code delivered to identifier proves —
// the same two words the MFA factors use, so the value can be handed straight to
// the gate.
func verificationChannel(identifier string) string {
	if store.LooksLikePhone(identifier) {
		return factor.SMS
	}
	return factor.Email
}

// codeLogin verifies a one-time code as the whole first factor.
//
// It is deliberately strict about WHEN it may run, because it is a way into an
// account that never involves a password:
//
//   - the application must have code sign-in switched on (EnableCodeSignin), the
//     same per-app policy the login descriptor advertises;
//   - delivery must be configured, or this process could not have sent the code
//     it is being asked to trust;
//   - the code is spent by [otp.Consume] whatever the outcome — one
//     use on a hit, one counted guess on a miss.
//
// A code stands for the account it was MINTED for, which is why the resolved user
// goes into the consume rather than only the identifier off the request. Every
// refusal is the same opaque false, so nothing here tells a caller which addresses
// have accounts.
func codeLogin(ctx context.Context, db orm.DB, f loginForm, user *schema.User) (bool, error) {
	app, err := ResolveApp(ctx, db, f.ClientId, f.Application)
	if err != nil {
		return false, err
	}
	if !sendsCodes(app) {
		return false, nil
	}
	return otp.ConsumeFor(ctx, db, CodePurpose(app), user, f.Username, f.Code, nowFunc())
}

// loginGrant completes a sign-in that has passed the gate: a device approval, a
// bare portal session, or a PKCE-bound authorization code. It is the ONE minting
// tail every interactive path reaches — the credential post and the second-factor
// finish alike — so the checks between "this is the user" and "here is the grant"
// are stated once and cannot be true of one path and false of another.
func loginGrant(c *zip.Ctx, db orm.DB, user *schema.User, f loginForm) error {
	return grant(c, db, user, f, true)
}

// resumeGrant is loginGrant for a person who presented no credential and was
// answered from the session they hold: the same mint, and their session keeps the
// auth_time of the sign-in it records.
func resumeGrant(c *zip.Ctx, db orm.DB, user *schema.User, f loginForm) error {
	return grant(c, db, user, f, false)
}

// grant is the one minting tail; proved says whether a credential was just shown.
func grant(c *zip.Ctx, db orm.DB, user *schema.User, f loginForm, proved bool) error {
	ctx := c.Context()

	// An account an operator archived (isForbidden) or deleted gets no grant, and is
	// told so HERE, where the credential has just been proven, rather than by a code
	// the token endpoint then refuses to redeem — which reached the person as an
	// opaque "exchange failed" with no reason in it. Only the holder of the
	// password or the code ever reaches this line, so saying why is no oracle; it
	// is the same refusal a provider's sign-in gets (federation.go).
	if user.IsForbidden || user.IsDeleted {
		return httpx.ErrCode(c, "the account is not permitted", CodeAccountNotPermitted)
	}

	// type=device: approve or refuse a pending RFC 8628 device authorization
	// against the identity now proven (device.go). The approval is judged by the
	// code's own application under mayApprove — MintFor's tenant rule, with every
	// reserved org refused — not by the portal app this form names.
	if f.Type == "device" {
		if f.Deny {
			return denyDevice(c, db, user, f.UserCode)
		}
		return approveDevice(c, db, user, f.UserCode)
	}

	app, err := ResolveApp(ctx, db, f.ClientId, f.Application)
	if err = Unanswered("client", err); IsUnanswered(err) {
		return httpx.Write(c, Unavailable())
	}
	if err != nil {
		return httpx.Err(c, err.Error())
	}

	// An account a founding application registered and left in its own org is
	// founded now, before it is minted a grant, so the first token it holds names
	// the org it works in. A failure is the store's, and does not refuse a person
	// who proved who they are: they are settled the next time they do.
	if settled, err := Settle(ctx, db, app, user); IsUnanswered(err) {
		return httpx.Write(c, Unavailable())
	} else if err != nil {
		slog.Error("iam: settle "+user.Owner+"/"+user.Name, "err", err)
	} else {
		user = settled
	}

	// Everything between "this is the user" and "here is the grant" — reserved-org
	// confinement, attendance, the tenant rule, the exact redirect_uri match,
	// S256-only PKCE and the public-client challenge requirement — is MintFor's.
	m := f.mint()
	m.Session = !proved
	m.Since = sessions.Since(c.Fiber())
	out, err := MintFor(ctx, db, app, user.Owner+"/"+user.Name, m)
	if IsUnanswered(err) || errors.Is(err, ErrUnrecorded) {
		return httpx.Write(c, Unavailable())
	}
	if errors.Is(err, errVoided) {
		return signedOut(c)
	}
	if errors.Is(err, errAttended) {
		return httpx.ErrCode(c, err.Error(), CodeLoginRequired)
	}
	if errors.Is(err, ErrEmailRequired) {
		return httpx.ErrCode(c, err.Error(), CodeEmailRequired)
	}
	if errors.Is(err, errBetaDenied) {
		// No code was minted. POST /v1/iam/login is a JSON API called via fetch()
		// by the hosted login page — NEVER a top-level browser navigation. Returning
		// a 302 to an external redirectUri causes fetch() to follow the redirect
		// cross-origin and fail with CSP/CORS "Failed to fetch". Return the
		// structured JSON error with CodeAccessDenied so the login page displays
		// the refusal cleanly (while GET /v1/iam/oauth/authorize prompt=none keeps
		// its OIDC 302 redirect in prompt.go).
		return httpx.ErrCode(c, err.Error(), CodeAccessDenied)
	}
	if err != nil {
		return httpx.Err(c, err.Error())
	}

	// Establish the durable session the portal + the gateway admin-guard read via
	// get-account. It happens for every interactive grant shape, because the thing
	// being recorded is that a human proved who they are to the IDENTITY PROVIDER —
	// and that is true whether they walked away with a bare portal sign-in or an
	// authorization code. The grant shape the RELYING PARTY asked for is a separate
	// question and has no business deciding whether the IdP remembers the human.
	//
	// Braiding those two together is what would cost single sign-on: gated under
	// `if f.Type != "code"`, the one path humans actually walk — every app sends
	// them through the code flow — would mint a code and leave no session, so the
	// IdP re-prompts for the password on every app while the silent-SSO branch has
	// nothing to read.
	//
	// sessions.Open is that rule, and it is where the wallet endpoint and the
	// return from another identity provider read it from too. Best-effort — a
	// session failure never blocks a valid login.
	//
	// Except for a credential shown through an application that is not the platform's
	// (through.go): this answer may be going to that application's owner. A person who is
	// already signed in here keeps the session they hold.
	if proved && Foreign(app) {
		if err := store.RecordSignin(ctx, db, user.Owner, user.Name); err != nil {
			slog.Error("iam: a sign-in was not stamped", "err", err)
		}
		return httpx.Ok(c, out)
	}
	if err := sessions.Open(ctx, c.Fiber(), db, user.Owner, user.Name, f.Application, proved); errors.Is(err, errVoided) {
		return signedOut(c)
	}

	// One return, one meaning: MintFor already yields the user id for a bare portal
	// sign-in and the authorization code for the code flow, so the SDK reads `data`
	// the same way either way. The old `if f.Type != "code"` early return restated
	// that distinction a second time and is gone — it is the same braiding of grant
	// shape into an unrelated decision, described above.
	return httpx.Ok(c, out)
}

// signedOut answers a sign-in the account ended while it was under way
// (store.Hold).
func signedOut(c *zip.Ctx) error {
	return httpx.ErrCode(c, "the account ended its sign-ins; sign in again", CodeLoginRequired)
}

// mint is the authorize passthrough this form carries, in the shape the one mint
// path takes.
func (f loginForm) mint() Mint {
	return Mint{
		Type:                f.Type,
		RedirectUri:         f.RedirectUri,
		State:               f.State,
		Scope:               f.Scope,
		Nonce:               f.Nonce,
		CodeChallenge:       f.CodeChallenge,
		CodeChallengeMethod: f.CodeChallengeMethod,
		Resource:            f.Resource,
	}
}

// resolveLoginUser looks a user up by the login identifier in org: among the
// accounts that live there, then among the accounts registered there.
//
// The second reach is what makes a per-person tenant reachable. A login screen
// names the APPLICATION's org — it is the only org the screen can know, since the
// person has not been identified yet — so an account that WORKS in an org of its
// own is not in the org being searched. The org it registered in still knows it,
// and [store.GetSignupByEmail] is that reach: the accounts org's applications
// registered, by the address they registered with, ambiguity refused, reserved
// orgs unreachable. An identifier that is not an address reaches them by the
// username they kept ([store.SignupByName]), under the same scope; a name two of
// them hold reaches nobody. A phone-shaped identifier no name matched reaches them
// by the number on file ([store.GetSignupByPhone]) — after the names, so a name
// still wins its own row exactly as it does in resolveInOrg, and a number two of
// them hold is ErrPhoneAmbiguous. Every application of the org reaches the same
// accounts, so a person who registered at hanzo.ai signs in at the console and the
// CLI, and a code-proved password reset — whose body names the org and no
// application — finds them too.
//
// It is not a cross-org lookup by address. Resolving an address across every org
// couples the accounts that merely share one — their lockout counters above all —
// and that stays refused: nothing here reads a row another org registered, or one
// that nothing registered.
//
// The live-in arm runs FIRST and is untouched, so every account that lives in the
// org resolves exactly as it always did, staff included.
func resolveLoginUser(ctx context.Context, db orm.DB, org, identifier string, members bool) (*schema.User, error) {
	user, err := resolveInOrg(ctx, db, org, identifier)
	if err != nil || user != nil {
		return user, err
	}
	if !strings.Contains(identifier, "@") {
		if user, err = resolveName(ctx, db, org, identifier, members); err != nil || user != nil || !store.LooksLikePhone(identifier) {
			return user, err
		}
		return store.GetSignupByPhone(ctx, db, org, identifier)
	}
	if user, err = store.GetSignupByEmail(ctx, db, org, identifier); err != nil || user != nil || !members {
		return user, err
	}
	return store.MemberByIdentifier(ctx, db, org, identifier)
}

// resolveName is resolveLoginUser's reach for a username that is not in org itself.
// A shared application's roster is asked first: the people org admitted by
// membership outrank a name anyone could register. Then the accounts org's
// applications registered, where a name held by exactly one of them resolves it and
// a name held by two resolves nobody.
func resolveName(ctx context.Context, db orm.DB, org, name string, members bool) (*schema.User, error) {
	if members {
		if user, err := store.MemberByIdentifier(ctx, db, org, name); err != nil || user != nil {
			return user, err
		}
	}
	user, held, err := store.SignupByName(ctx, db, org, name)
	if err != nil || held != 1 {
		return nil, err
	}
	return user, nil
}

// servesMembers reports whether this sign-in is for a SHARED application of the
// org it names. Such an app serves the people org admits by membership, from homes
// of their own, so its sign-in resolves them through org's roster
// (store.MemberByIdentifier). Any other app searches only the org itself.
func servesMembers(ctx context.Context, db orm.DB, f loginForm) (bool, error) {
	app, err := ResolveApp(ctx, db, f.ClientId, f.Application)
	if err = Unanswered("client", err); IsUnanswered(err) {
		return false, err
	}
	return err == nil && app != nil && app.IsShared && app.ServesAnyOrg() && app.Organization == f.Organization, nil
}

// resolveInOrg resolves the login identifier within one org, resolving NAME FIRST
// and email second — legacy's own precedence (object.GetUserByFields tries the
// user NAME before the email/phone). This is
// load-bearing at cutover when two rows collide on an email: e.g. org hanzo holds
// both `hanzo/z` (name z, email z@hanzo.ai) and `hanzo/z@hanzo.ai` (name
// z@hanzo.ai, same email). The ROPC/login username "z@hanzo.ai" must resolve to
// the NAME match (hanzo/z@hanzo.ai) exactly as legacy did — an email-first lookup
// would silently authenticate the OTHER identity. The `@` gate stays only to skip
// a pointless email lookup for a plain username.
func resolveInOrg(ctx context.Context, db orm.DB, org, identifier string) (*schema.User, error) {
	if u, err := store.GetUserByName(ctx, db, org, identifier); err != nil || u != nil {
		return u, err
	}
	if strings.Contains(identifier, "@") {
		return store.GetUserByEmail(ctx, db, org, identifier)
	}
	// Phone LAST, and only for something shaped like a phone number. It runs after
	// name so a user literally named "12345" still wins their own row, and the
	// shape gate keeps an ordinary username from turning into a phone lookup.
	//
	// GetUserByPhone refuses to pick between two rows carrying one number
	// (ErrPhoneAmbiguous). That error is returned, not swallowed into "no such
	// user": the caller must not authenticate anyone against a number that
	// identifies two accounts.
	if store.LooksLikePhone(identifier) {
		return store.GetUserByPhone(ctx, db, org, identifier)
	}
	return nil, nil
}

// loginOrgPasswordType returns the organization's PasswordType — the fallback
// when a user row carries none. A missing org yields "" (the user's own type
// then decides; if neither is set, cred.Verify fails closed rather than guessing
// an algorithm).
// A store that did not answer is an error, not the default: with it a right
// password would be counted as a wrong one.
func loginOrgPasswordType(ctx context.Context, db orm.DB, org string) (string, error) {
	o, err := store.GetOrganizationByName(ctx, db, org)
	if err = Unanswered("organization", err); IsUnanswered(err) {
		return "", err
	}
	if err != nil || o == nil {
		return "", nil
	}
	return o.PasswordType, nil
}

// adoptQuery takes the authorize request from the QUERY STRING when the body
// did not carry it.
//
// The login form is posted to the URL the authorize step handed the page, and
// that URL already carries the OAuth request. The BODY is the credential:
//
//	POST /v1/iam/login?clientId=…&redirectUri=…&scope=openid+profile+email&nonce=…&code_challenge=…
//	{"type":"code","username":…,"password":…,"application":…,"organization":…}
//
// Both spellings are read because the query has two authors: this server's own
// authorize endpoint writes RFC snake_case (authorizeForwardQuery), the
// @hanzo/iam SDK writes camelCase. The body binds camelCase only. Body wins
// when both are present; the query is a fallback, never an override — a value
// adopted here still runs every check the body path runs, so an unregistered
// redirect_uri is refused exactly as before.
//
// Reading only the body threw away a request the client HAD sent in full, and
// the damage surfaced two hops away at the relying party: no scope means no
// `openid`, so /token answered 200 with NO id_token (a KeyError in every strict
// OIDC client) and userinfo withheld `email`; no nonce failed the id_token
// claim check; no redirect_uri skipped the RFC 6749 §4.1.3 binding at
// redemption. One lookup site, so no parameter can be forgotten alone again.
func adoptQuery(c *zip.Ctx, f *loginForm) {
	adopt := func(dst *string, keys ...string) {
		if *dst == "" {
			for _, k := range keys {
				if v := c.Query(k); v != "" {
					*dst = v
					return
				}
			}
		}
	}
	adopt(&f.ClientId, "client_id", "clientId")
	adopt(&f.RedirectUri, "redirect_uri", "redirectUri")
	adopt(&f.Scope, "scope")
	adopt(&f.State, "state")
	adopt(&f.Nonce, "nonce")
	adopt(&f.Resource, "resource")
	adopt(&f.CodeChallenge, "code_challenge", "codeChallenge")
	adopt(&f.CodeChallengeMethod, "code_challenge_method", "codeChallengeMethod")
	adopt(&f.Prompt, "prompt")
	adopt(&f.LoginHint, "login_hint", "loginHint")
}

// sessionUser re-reads the account a session names: nil when it has since been
// forbidden or deleted, so a session never outlives the account it was opened for.
func sessionUser(ctx context.Context, db orm.DB, sc *sessions.Cookie) *schema.User {
	u, err := store.GetUserByName(ctx, db, sc.Owner, sc.Name)
	if err != nil || u == nil || u.IsForbidden || u.IsDeleted {
		return nil
	}
	return u
}
