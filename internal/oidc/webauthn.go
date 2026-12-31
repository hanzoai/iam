// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wan "github.com/go-webauthn/webauthn/webauthn"

	"hanzo.ai/orm"
	fiber "zap-proto.io/fiber/v3"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The two WebAuthn ceremonies. REGISTRATION enrolls a passkey on an account;
// ASSERTION signs in with one. Each is a pair — a begin that hands the browser a
// challenge, and a finish that verifies what the authenticator signed over it.
//
// Everything cryptographic is go-webauthn's: CBOR and COSE decoding, attestation,
// signature verification, the flag and origin checks. This file is the four things
// the library cannot know — which relying party we are, who the ceremony is for,
// where the half-finished state lives, and what a completed sign-in yields.
//
// It sits in this package rather than beside the credential rows because it is a
// LOGIN ENDPOINT, and every rule a login endpoint must not forget is here and
// unexported: callerOf (cookie-or-bearer), Gate (the second factor), loginGrant
// (the one mint path and the session it opens). A ceremony written elsewhere would
// have to be handed all three, and an endpoint that can be handed a rule is an
// endpoint that can be built without one. The passkey ROWS stay where they are —
// internal/webauthn lists, renames and revokes exactly what this writes, over the
// same schema.WebauthnCredential table, keyed by the same schema.CredentialName.

// The four addresses the hosted login page and the account page already call.
const (
	PathWebauthnRegisterBegin  = "/v1/iam/webauthn/signup/begin"
	PathWebauthnRegisterFinish = "/v1/iam/webauthn/signup/finish"
	PathWebauthnLoginBegin     = "/v1/iam/webauthn/signin/begin"
	PathWebauthnLoginFinish    = "/v1/iam/webauthn/signin/finish"
)

// routeWebauthn registers both ceremonies on the PUBLIC group. Assertion is public
// by construction — a person holds no credential until it gives them one — and
// registration authenticates ITSELF through callerOf, the same session-cookie-or-
// bearer resolution the account endpoint uses, because the portal page that enrolls
// a passkey holds a cookie and no bearer.
func routeWebauthn(r *zip.Group, db orm.DB) {
	r.Raw(http.MethodGet, PathWebauthnRegisterBegin, registerBegin(db))
	r.Raw(http.MethodPost, PathWebauthnRegisterFinish, registerFinish(db))
	r.Raw(http.MethodGet, PathWebauthnLoginBegin, assertBegin(db))
	r.Raw(http.MethodPost, PathWebauthnLoginFinish, assertFinish(db))
}

// errNoPasskey is the ONE refusal every way an assertion can fail to start
// collapses to — no such account, no passkey on it, or a name in another org.
// They read alike so a prober cannot use the login form to learn which accounts
// exist or which of them hold a passkey.
const errNoPasskey = "no passkey is registered for this account"

// relyingParty is the WebAuthn relying party for the brand serving this request.
//
// A passkey is bound to ONE relying party id for life, and a browser releases it
// only to an origin that id is a suffix of. So the id is not a free choice: it must
// be the host a person actually signs in at. That host is already decided — the
// issuer resolver pins it per brand from trusted config, and the native endpoints
// relocate a request that arrives anywhere else onto it — so the id is READ from
// there rather than configured a second time. One value, one place: a passkey works
// at exactly the origin that brand's tokens are issued from, and a spoofed
// X-Forwarded-Host can at most select an already-configured brand (c.Host() is
// header-immune), never name a relying party of the caller's choosing.
//
// User verification is REQUIRED here, which is what makes the browser demand Face
// ID, Touch ID or a PIN before the authenticator will sign. A resident key is
// required too: that is what makes the credential a passkey the device holds and
// syncs, rather than a blob only our server can hand back.
func relyingParty(host string) (*wan.WebAuthn, error) {
	issuer, err := resolveIssuer(host)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("passkeys are not available on this host")
	}
	return wan.New(&wan.Config{
		RPID:          u.Hostname(),
		RPDisplayName: u.Hostname(),
		RPOrigins:     []string{issuer},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
}

// holder is what a ceremony sees of a person: the stable handle an authenticator
// files a passkey under, a name to show in the prompt, and the passkeys already on
// the account.
//
// The handle is subjectOf — the SAME stable opaque id the `sub` claim carries. An
// authenticator stores it beside the passkey and returns it on every assertion, and
// the library refuses an assertion whose handle does not match, so it has to be a
// value that never moves. The (owner, name) pair is not one: a rename would orphan
// every passkey on the account.
type holder struct {
	user  *schema.User
	creds []wan.Credential
}

func (h holder) WebAuthnID() []byte                    { return []byte(subjectOf(h.user)) }
func (h holder) WebAuthnName() string                  { return h.user.Name }
func (h holder) WebAuthnCredentials() []wan.Credential { return h.creds }

// WebAuthnDisplayName is what the passkey prompt shows the person. Their display
// name when they have one, else the name they signed up with — never an empty
// string, which some authenticators render as an unnamed entry the person cannot
// tell from anyone else's.
func (h holder) WebAuthnDisplayName() string {
	if h.user.DisplayName != "" {
		return h.user.DisplayName
	}
	return h.user.Name
}

// passkeys loads the passkeys registered on an account as the values the ceremony
// verifies against. The query is by the credential's User field — the "owner/name"
// of the principal it authenticates — so it returns this person's passkeys and
// never a tenant-mate's.
func passkeys(ctx context.Context, db orm.DB, user *schema.User) ([]wan.Credential, error) {
	rows, err := orm.TypedQuery[schema.WebauthnCredential](db).
		Filter("User=", user.Owner+"/"+user.Name).GetAll(ctx)
	if err != nil {
		return nil, err
	}
	creds := make([]wan.Credential, 0, len(rows))
	for _, row := range rows {
		creds = append(creds, credentialOf(row))
	}
	return creds, nil
}

// credentialOf reads a stored row as the library's credential value.
func credentialOf(row *schema.WebauthnCredential) wan.Credential {
	transports := make([]protocol.AuthenticatorTransport, 0, len(row.Transport))
	for _, t := range row.Transport {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	return wan.Credential{
		ID:                row.CredentialId,
		PublicKey:         row.PublicKey,
		AttestationType:   row.AttestationType,
		AttestationFormat: row.AttestationFormat,
		Transport:         transports,
		Flags: wan.CredentialFlags{
			UserPresent:    row.UserPresent,
			UserVerified:   row.UserVerified,
			BackupEligible: row.BackupEligible,
			BackupState:    row.BackupState,
		},
		Authenticator: wan.Authenticator{
			AAGUID:       row.Aaguid,
			SignCount:    row.SignCount,
			CloneWarning: row.CloneWarning,
			Attachment:   protocol.AuthenticatorAttachment(row.Attachment),
		},
	}
}

// write stores a verified credential on the account. The row is keyed exactly as
// internal/webauthn keys one, so a passkey enrolled here is the passkey that
// surface lists and revokes.
func write(ctx context.Context, db orm.DB, user *schema.User, cred *wan.Credential) error {
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	name := schema.CredentialName(cred.ID)
	row := orm.New[schema.WebauthnCredential](db)
	row.Owner = user.Owner
	row.Name = name
	row.CreatedTime = nowFunc().UTC().Format(time.RFC3339)
	row.User = user.Owner + "/" + user.Name
	row.CredentialId = cred.ID
	row.PublicKey = cred.PublicKey
	row.AttestationType = cred.AttestationType
	row.AttestationFormat = cred.AttestationFormat
	row.Transport = transports
	row.UserPresent = cred.Flags.UserPresent
	row.UserVerified = cred.Flags.UserVerified
	row.BackupEligible = cred.Flags.BackupEligible
	row.BackupState = cred.Flags.BackupState
	row.Aaguid = cred.Authenticator.AAGUID
	row.SignCount = cred.Authenticator.SignCount
	row.CloneWarning = cred.Authenticator.CloneWarning
	row.Attachment = string(cred.Authenticator.Attachment)
	row.SetId(user.Owner + "/" + name)
	return row.CreateCtx(ctx)
}

// count records what an assertion revealed about the authenticator: its signature
// counter, and whether that counter went BACKWARDS. A counter that fails to advance
// is how a cloned authenticator gives itself away, and the warning is only worth
// anything if it survives the request that noticed it.
//
// Best-effort. The person has already proven who they are; failing the sign-in
// because a counter could not be written would refuse a legitimate login over
// bookkeeping.
func count(ctx context.Context, db orm.DB, user *schema.User, cred *wan.Credential) {
	row, err := orm.Get[schema.WebauthnCredential](db, user.Owner+"/"+schema.CredentialName(cred.ID))
	if err != nil {
		return
	}
	row.SignCount = cred.Authenticator.SignCount
	row.CloneWarning = cred.Authenticator.CloneWarning
	row.BackupState = cred.Flags.BackupState
	_ = row.UpdateCtx(ctx)
}

// webauthnAssertCookie holds an in-flight second-factor WebAuthn assertion
// challenge separately from challengeCookie so cancelling a passkey prompt does
// not clobber the active KindMfa/KindFederation challenge.
const webauthnAssertCookie = "__Host-hanzo_webauthn"

func setWebauthnAssertCookie(c *zip.Ctx, id string) {
	c.Fiber().Cookie(&fiber.Cookie{
		Name:     webauthnAssertCookie,
		Value:    id,
		Path:     "/",
		MaxAge:   int(challengeTTL / time.Second),
		HTTPOnly: true,
		Secure:   true,
		SameSite: fiber.CookieSameSiteLaxMode,
	})
}

func clearWebauthnAssertCookie(c *zip.Ctx) {
	c.Fiber().Cookie(&fiber.Cookie{
		Name:     webauthnAssertCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HTTPOnly: true,
		Secure:   true,
		SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// hold files the ceremony's own state — the library session, which carries the
// challenge bytes, the relying party id, the allowed credentials and the user
// verification requirement — on a single-use LoginChallenge row, and hands the
// browser its opaque id in the host-only cookie the finish returns.
//
// The subject rides INSIDE the row, so the finish learns whom it is acting for
// from the burned challenge and never from the request.
func hold(c *zip.Ctx, db orm.DB, kind string, user *schema.User, s *wan.SessionData) error {
	return holdWithOffered(c, db, kind, user, s, nil)
}

func holdWithOffered(c *zip.Ctx, db orm.DB, kind string, user *schema.User, s *wan.SessionData, offered []string) error {
	payload, err := json.Marshal(s)
	if err != nil {
		return err
	}
	id, err := mintChallenge(c.Context(), db, kind, user.Owner+"/"+user.Name, string(payload), offered, challengeTTL, nowFunc(), sessions.Since(c.Fiber()))
	if err != nil {
		return err
	}
	if kind == KindAssert && len(offered) == 2 {
		setWebauthnAssertCookie(c, id)
	} else {
		SetChallenge(c, id)
		if kind == KindAssert {
			// A second-step prompt left behind must not answer for this ceremony.
			clearWebauthnAssertCookie(c)
		}
	}
	return nil
}

// resume spends the outstanding ceremony and returns the person it was minted for
// together with the session that pins it and any linked ceremony metadata.
//
// Taking the challenge SPENDS it, atomically, so an assertion captured off the wire
// and replayed against the same id loses the race to the row lock. The subject is
// read from the burned row, so a body naming another account cannot redirect the
// ceremony, and the kind is demanded, so a challenge minted to enroll a passkey can
// never be answered as a sign-in.
func resume(c *zip.Ctx, db orm.DB, kind string) (*schema.User, wan.SessionData, []string, error) {
	ctx := c.Context()
	var s wan.SessionData
	id := ""
	usedWebauthnCookie := false
	if kind == KindAssert {
		if ck := c.Fiber().Cookies(webauthnAssertCookie); ck != "" {
			id = ck
			usedWebauthnCookie = true
		}
	}
	if id == "" {
		id = ReadChallenge(c, "")
	}
	ch, err := TakeChallenge(ctx, db, id, kind, nowFunc())
	if err != nil {
		return nil, s, nil, err
	}
	if usedWebauthnCookie {
		clearWebauthnAssertCookie(c)
	} else {
		ClearChallenge(c)
	}
	if err := json.Unmarshal([]byte(ch.Payload), &s); err != nil {
		return nil, s, nil, ErrChallenge
	}
	owner, name, _ := strings.Cut(ch.Subject, "/")
	user, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil || user == nil {
		return nil, s, nil, ErrChallenge
	}
	if ch.Proved > 0 {
		sessions.SetSince(c.Fiber(), ch.Proved)
	}
	return user, s, ch.Offered, nil
}

// verified reports whether the authenticator actually verified the person — the UV
// bit in the data it signed over.
//
// This is asked directly, of the assertion, rather than left to the requirement
// carried in the session. The library derives its own check from
// session.UserVerification, and that value makes a round trip through JSON on the
// challenge row; a field lost or renamed in transit would turn the check off and
// nothing would look wrong. Read off the signed authenticator data, the answer
// depends on the assertion alone.
//
// Without it a passkey proves possession of a device and nothing about who is
// holding it — which is the whole distinction between a key in a pocket and a
// finger on a sensor.
func verified(cred *wan.Credential) bool { return cred.Flags.UserVerified }

// registerBegin starts enrolling a passkey for the signed-in person: it returns the
// options their browser hands to the authenticator.
//
// Passkeys already on the account are EXCLUDED, so a second enrollment on a device
// that already holds one is refused by the authenticator itself rather than
// silently producing a duplicate the person cannot tell apart.
func registerBegin(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()
		var user *schema.User
		var enrollID string
		owner, name, err := callerOf(ctx, c, db)
		if err != nil {
			if errors.Is(err, sessions.ErrForgeable) || IsUnanswered(err) {
				return refuseCaller(c, err, "please sign in first")
			}
			// Also accept an enrollment-only KindEnroll challenge so users subject
			// to mandatory 2FA can register their first WebAuthn passkey before any
			// full session or access token exists.
			eu, ech, eerr := ResolveEnrollChallenge(c, db)
			if IsUnanswered(eerr) {
				return httpx.Write(c, Unavailable())
			}
			if eerr != nil || eu == nil || !EnrollOffers(ech, factor.WebAuthn) {
				return refuseCaller(c, err, "please sign in first")
			}
			user, enrollID = eu, ech.Name
		} else {
			user, err = store.GetUserByName(ctx, db, owner, name)
			if err = Unanswered("account", err); IsUnanswered(err) {
				return httpx.Write(c, Unavailable())
			}
			if err != nil || user == nil {
				return httpx.Err(c, "please sign in first")
			}
		}
		rp, err := relyingParty(c.Host())
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		creds, err := passkeys(ctx, db, user)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		exclude := make([]protocol.CredentialDescriptor, 0, len(creds))
		for i := range creds {
			exclude = append(exclude, creds[i].Descriptor())
		}
		creation, session, err := rp.BeginRegistration(holder{user: user, creds: creds},
			wan.WithExclusions(exclude))
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		var offered []string
		if enrollID != "" {
			offered = []string{enrollID}
		}
		if err := holdWithOffered(c, db, KindRegister, user, session, offered); err != nil {
			return httpx.Err(c, err.Error())
		}
		return c.JSON(200, creation)
	}
}

// registerFinish verifies the newly created passkey and stores it, so the person
// can sign in with their device from then on.
//
// Only this site's own pages may finish an enrollment, and only as JSON.
func registerFinish(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()
		// The challenge cookie registerBegin set names the account here, and a
		// browser attaches it to a form any page on the site posts, so the finish
		// is judged by the rule every write on a cookie's authority is, before the
		// challenge is spent.
		if sessions.Forgeable(sessions.RequestOf(c.Fiber())) {
			return httpx.Fail(c, http.StatusForbidden, sessions.ErrForgeable.Error(), "")
		}
		user, session, offered, err := resume(c, db, KindRegister)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		rp, err := relyingParty(c.Host())
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		parsed, err := protocol.ParseCredentialCreationResponseBytes(c.Fiber().Body())
		if err != nil {
			return httpx.Err(c, "the passkey could not be read")
		}
		creds, err := passkeys(ctx, db, user)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		cred, err := rp.CreateCredential(holder{user: user, creds: creds}, session, parsed)
		if err != nil {
			return httpx.Err(c, "the passkey could not be verified")
		}
		// Refuse here rather than at the first sign-in. A passkey enrolled without
		// verification can never satisfy an assertion, so storing it would hand
		// somebody a credential that looks registered and fails every time they use it.
		if !verified(cred) {
			return httpx.Err(c, "the passkey must be released by a fingerprint, face or PIN")
		}
		enrollID := ""
		if len(offered) > 0 {
			enrollID = offered[0]
		}
		err = db.RunInTransaction(ctx, func(tx orm.DB) error {
			if err := holdAccount(ctx, tx, user.Owner+"/"+user.Name, sessions.Since(c.Fiber())); err != nil {
				return err
			}
			if enrollID == "" {
				return write(ctx, tx, user, cred)
			}
			fresh, err := store.LockUser(tx, user)
			if err != nil {
				return err
			}
			if err := EnrollCurrent(ctx, tx, &schema.LoginChallenge{Name: enrollID}, fresh); err != nil {
				return err
			}
			if err := write(ctx, tx, user, cred); err != nil {
				return err
			}
			return MarkEnrollComplete(ctx, tx, enrollID, factor.WebAuthn)
		})
		if errors.Is(err, errVoided) {
			return signedOut(c)
		}
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		if enrollID != "" {
			SetChallengeTTL(c, enrollID, enrollTTL)
			return httpx.Ok(c, schema.CredentialName(cred.ID), map[string]any{
				"challenge": enrollID,
				"enrolled":  true,
			})
		}
		return httpx.Ok(c, schema.CredentialName(cred.ID))
	}
}

// assertBegin starts a passkey sign-in: it returns the challenge the person's
// authenticator signs.
//
// The account is named in the query, and the challenge is bound to it, so what may
// answer is decided here — by the server, from the row — and the finish checks the
// answer against that decision rather than recomputing it.
func assertBegin(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()
		var user *schema.User
		var offered []string

		owner, name := strings.TrimSpace(c.Query("owner")), strings.TrimSpace(c.Query("name"))
		if owner == "" && name == "" {
			// Second-factor WebAuthn assertion for an active KindMfa or
			// KindFederation challenge that offered WebAuthn.
			cid := strings.TrimSpace(c.Header("X-MFA-Challenge"))
			if cid == "" {
				cid = ReadChallenge(c, "")
			}
			now := nowFunc()
			var parent *schema.LoginChallenge
			for _, kind := range []string{KindMfa, KindFederation} {
				if ch, err := PeekChallenge(ctx, db, cid, kind, now); err == nil && offers(ch, factor.WebAuthn) {
					parent = ch
					break
				}
			}
			if parent == nil {
				return httpx.Err(c, errNoPasskey)
			}
			po, pn, _ := strings.Cut(parent.Subject, "/")
			u, err := store.GetUserByName(ctx, db, po, pn)
			if err != nil || u == nil {
				return httpx.Err(c, errNoPasskey)
			}
			user = u
			offered = []string{parent.Kind, parent.Name}
		} else {
			if owner == "" || name == "" {
				return httpx.Err(c, errNoPasskey)
			}
			// The same resolver every other endpoint uses: name first, then email. Signup
			// never asks for a username, so the identifier a customer actually has is
			// their email — a name-only lookup answers "no passkey" for an account
			// that has one, and the refusal is indistinguishable from the real thing.
			u, err := resolveInOrg(ctx, db, owner, name)
			if err != nil || u == nil {
				return httpx.Err(c, errNoPasskey)
			}
			user = u
		}
		rp, err := relyingParty(c.Host())
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		creds, err := passkeys(ctx, db, user)
		if err != nil || len(creds) == 0 {
			return httpx.Err(c, errNoPasskey)
		}
		assertion, session, err := rp.BeginLogin(holder{user: user, creds: creds})
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		if err := holdWithOffered(c, db, KindAssert, user, session, offered); err != nil {
			return httpx.Err(c, err.Error())
		}
		return c.JSON(200, assertion)
	}
}

// assertFinish verifies the signed challenge and signs the person in.
//
// It answers exactly as a password sign-in does — the same envelope, through the
// same grant — so nothing downstream branches on how somebody arrived.
func assertFinish(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()
		user, session, offered, err := resume(c, db, KindAssert)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		rp, err := relyingParty(c.Host())
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		parsed, err := protocol.ParseCredentialRequestResponseBytes(c.Fiber().Body())
		if err != nil {
			return httpx.Err(c, "the passkey response could not be read")
		}
		creds, err := passkeys(ctx, db, user)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		cred, err := rp.ValidateLogin(holder{user: user, creds: creds}, session, parsed)
		if err != nil {
			return httpx.Err(c, errNoPasskey)
		}
		if !verified(cred) {
			return httpx.Err(c, errNoPasskey)
		}
		count(ctx, db, user, cred)

		// Completing an outstanding KindMfa or KindFederation second-factor challenge.
		if len(offered) == 2 && offered[0] != "" && offered[1] != "" {
			parentKind, parentID := offered[0], offered[1]
			if parentKind == KindMfa {
				if same, err := finishesWhereItBegan(ctx, db, parentID, assertForm(c)); err != nil {
					return httpx.Write(c, answerUnread("client", err))
				} else if !same {
					return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
				}
			}
			parent, err := TakeChallenge(ctx, db, parentID, parentKind, nowFunc())
			if err != nil || parent.Subject != user.Owner+"/"+user.Name {
				return httpx.Err(c, ErrChallenge.Error())
			}
			ClearChallenge(c)
			sessions.SetSince(c.Fiber(), parent.Proved)
			if parentKind == KindFederation {
				var p fedResumeParams
				if err := json.Unmarshal([]byte(parent.Payload), &p); err != nil {
					return httpx.Err(c, "internal error")
				}
				if done, err := enrollAfterProof(c, db, user, parent, enrollPayload{Source: "federation", Fed: &p}, nowFunc()); done || err != nil {
					return err
				}
				app, err := store.GetApplicationByClientId(ctx, db, p.ClientId)
				if err != nil || app == nil {
					return httpx.Err(c, "the client application is unavailable")
				}
				if !app.IsRedirectUriValid(p.RedirectUri) {
					return httpx.Err(c, "invalid redirect_uri")
				}
				if user.NeedUpdatePassword {
					return mintPasswordChangeResponse(c, db, user, passwordChangePayload{Source: "federation", Fed: &p}, nowFunc())
				}
				loc, err := federationMint(c, db, app, user, p, nowFunc())
				if err != nil {
					return fedResumeError(c, err)
				}
				return httpx.Ok(c, loc)
			}
			af := assertForm(c)
			if done, err := enrollAfterProof(c, db, user, parent, enrollPayload{Source: "login", Login: sanitizeEnrollForm(&af)}, nowFunc()); done || err != nil {
				return err
			}
			if c.Query("enableMfaRemember") == "true" && parent.Purpose == "" {
				if err := remember(c, db, user); err != nil {
					return httpx.Err(c, err.Error())
				}
			}
			if gated, err := passwordGate(c, db, user, &af, nowFunc()); err != nil {
				return httpx.Err(c, err.Error())
			} else if gated {
				return nil
			}
			return loginGrant(c, db, user, af)
		}

		f := assertForm(c)
		// The second-factor gate belongs HERE — after the passkey proves the identity,
		// before any code or session exists. Passing factor.WebAuthn tells the gate
		// a UV=true passkey was just verified (satisfying mandatory 2FA for passkey-only
		// accounts while still challenging accounts that also enabled TOTP).
		org, err := store.GetOrganizationByName(ctx, db, user.Owner)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		gated, err := gateWithLogin(c, db, user, org, factor.WebAuthn, &f)
		if err != nil {
			return httpx.Err(c, err.Error())
		}
		if gated {
			return nil
		}
		return loginGrant(c, db, user, f)
	}
}

// assertForm reads the authorize passthrough a passkey sign-in carries. It rides in
// the QUERY because the body is the assertion itself — the exact bytes the
// authenticator signed over, which nothing may add a field to.
//
// The account is deliberately absent: identity comes from the burned challenge, and
// these values decide only what the sign-in HANDS BACK.
func assertForm(c *zip.Ctx) loginForm {
	return loginForm{
		Type:                c.Query("responseType"),
		ClientId:            c.Query("clientId"),
		RedirectUri:         c.Query("redirectUri"),
		State:               c.Query("state"),
		Scope:               c.Query("scope"),
		Nonce:               c.Query("nonce"),
		CodeChallenge:       c.Query("codeChallenge"),
		CodeChallengeMethod: c.Query("challengeMethod"),
		Resource:            c.Query("resource"),
	}
}
