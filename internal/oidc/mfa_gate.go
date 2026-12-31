// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"hanzo.ai/orm"
	fiber "zap-proto.io/fiber/v3"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The login-time second-factor gate. A verified password proves ONE factor;
// everything here decides whether a SECOND is owed before any token or device
// approval is minted. It is the counterpart to the enrollment surface in
// internal/mfa — enrollment decides what factors a user HAS, this decides when the
// sign-in must present one.
//
// The two answers are v1's protocol STRINGS (object/factor.go:50-54): the client
// string-compares `data` against them, so they are serialized format, not internal
// names. Any other shape and the client reads the answer as an authorization code
// and the factor is skipped.
const (
	// RequiredMfa — the organization requires a factor this user has not enrolled;
	// the client must divert to enrollment.
	RequiredMfa = "RequiredMfa"
	// NextMfa — the user has factors; data2 carries the allowed ones and the client
	// must post one back. NO code is minted with this answer.
	NextMfa = "NextMfa"
	// NeedUpdatePassword — the account is flagged needUpdatePassword=true and
	// must set a fresh password via PUT /v1/iam/password before any session or
	// token is issued.
	NeedUpdatePassword = "NeedUpdatePassword"
)

// Gate is the second-factor decision — the ONE place a sign-in is held. It answers
// the request itself and reports true when it did; a false means this principal has
// proven everything it owes and the caller may mint.
//
// Every path that signs a user in calls this BEFORE minting a token or approving a
// device — one function, every call site, because a gate that exists in one branch
// is not a gate. It is exported for the login endpoints outside this package (the
// wallet's, internal/wallet) for exactly that reason: a second copy of the policy
// is how one of them ends up not having it.
//
// verificationType names the factor the caller already proved, so the challenge
// never offers it back. "" excludes nothing (a password proves none of the
// offerable factors, and neither does a wallet signature).
func Gate(c *zip.Ctx, db orm.DB, user *schema.User, org *schema.Organization, verificationType string) (bool, error) {
	return gateWithLogin(c, db, user, org, verificationType, nil)
}

// Owes reports whether Gate would hold user: a second factor is due, one has to be
// enrolled, or the password has to change.
func Owes(ctx context.Context, db orm.DB, user *schema.User, org *schema.Organization) (bool, error) {
	if factor.Enabled(user) || factor.Mandatory(org, user) || user.NeedUpdatePassword {
		return true, nil
	}
	missing, err := factor.RequiredFactors(ctx, db, org, user)
	return len(missing) > 0, Unanswered("factors", err)
}

func gateWithLogin(c *zip.Ctx, db orm.DB, user *schema.User, org *schema.Organization, verificationType string, form *loginForm) (bool, error) {
	ctx := c.Context()
	now := nowFunc()

	// The organization (or built-in mandatory 2FA policy for admin/hanzo)
	// REQUIRES a factor this user has not enrolled: issue a tightly scoped,
	// short-lived enrollment-only challenge so the user can enroll TOTP or a
	// WebAuthn passkey and complete sign-in without receiving a full session or
	// token beforehand.
	missing, err := factor.RequiredFactors(ctx, db, org, user)
	if err != nil {
		return true, Unanswered("factors", err)
	}
	if len(missing) > 0 {
		allow, err := proofBeforeEnroll(c, db, user, org, verificationType, now)
		if recoveryOnly(user, err) {
			return true, holdFor(c, db, user, verificationType, nil, true, now)
		}
		if errors.Is(err, errUnanswerable) || errors.Is(err, errUnsent) {
			return true, httpx.Err(c, err.Error())
		}
		if err != nil {
			return true, err
		}
		if len(allow) > 0 {
			return true, holdFor(c, db, user, verificationType, allow, true, now)
		}
		return true, mintEnrollResponse(c, db, user, missing, enrollPayload{
			Source: "login",
			Login:  sanitizeEnrollForm(form),
		}, now)
	}

	mandatory := factor.Mandatory(org, user)
	strongOnly := factor.StrongOnly(user)
	if !factor.Enabled(user) && !mandatory {
		return passwordGate(c, db, user, form, now)
	}
	// A user in a mandatory 2FA org who just proved a UV=true WebAuthn passkey
	// and has no additional TOTP/SMS/Email factor enabled has satisfied 2FA.
	if mandatory && verificationType == factor.WebAuthn && !factor.Enabled(user) {
		return passwordGate(c, db, user, form, now)
	}

	// "Remember this device" — an open window on THIS device skips the factor.
	if remembered(c, user, now) {
		return passwordGate(c, db, user, form, now)
	}

	n, err := factor.PasskeyCount(ctx, db, user)
	if err != nil {
		return true, Unanswered("factors", err)
	}
	hasPasskey := n > 0

	allow := allowListFor(user, org, verificationType, strongOnly, hasPasskey)
	if len(allow) == 0 && mandatory && verificationType == factor.SMS {
		allow = emailAfterText(user, org)
	}
	if len(allow) == 0 {
		if mandatory {
			if verificationType == factor.WebAuthn || verificationType == factor.App {
				return passwordGate(c, db, user, form, now)
			}
			if recoveryOnly(user, errUnanswerable) {
				return true, holdFor(c, db, user, verificationType, nil, false, now)
			}
			return true, httpx.Err(c, errUnanswerable.Error())
		}
		gated, err := nothingToAsk(c, db, user, verificationType, form, now)
		if gated || err != nil {
			return gated, err
		}
		return passwordGate(c, db, user, form, now)
	}

	// A delivered factor has to actually be delivered. Sending here — rather than
	// leaving it to a client that would have to name a destination — is what makes the
	// send key and the verify key the same value: both are factor.Destination.
	allow = deliver(c, db, user, allow, now)
	if verificationType != factor.Email {
		allow = appendEmailOption(user, org, allow)
	}
	if len(allow) == 0 {
		if recoveryOnly(user, errUnsent) {
			return true, holdFor(c, db, user, verificationType, nil, false, now)
		}
		return true, httpx.Err(c, errUnsent.Error())
	}
	return true, holdFor(c, db, user, verificationType, allow, false, now)
}

// appendEmailOption adds the account's confirmed email as an on-demand second-factor
// confirmation option when the sign-in has NOT already used email as its first factor
// and at least one other factor is already on offer (so mandatory strong-2FA enrollment
// is still enforced by RequiredFactors, and unsolicited emails are not sent unless the
// user explicitly selects Email on the two-step verification screen).
func appendEmailOption(user *schema.User, org *schema.Organization, allow []*schema.MfaProps) []*schema.MfaProps {
	if user == nil || len(allow) == 0 || !otp.DeliveryConfigured() {
		return allow
	}
	if !(user.EmailVerified || user.MfaEmailEnabled) {
		return allow
	}
	dest := factor.Destination(user, factor.Email)
	if dest == "" || factor.Hidden(org, user, factor.Email) {
		return allow
	}
	for _, p := range allow {
		if p.MfaType == factor.Email {
			return allow
		}
	}
	hours := 0
	if org != nil {
		hours = org.MfaRememberInHours
	}
	return append(allow, &schema.MfaProps{
		MfaType:            factor.Email,
		Enabled:            true,
		IsPreferred:        false,
		MfaRememberInHours: hours,
		Sent:               false,
		Destination:        mask(factor.Email, dest),
	})
}

// holdFor parks a sign-in until one of allow answers it. enroll marks one that leads to
// enrollment rather than to a session.
func holdFor(c *zip.Ctx, db orm.DB, user *schema.User, proven string, allow []*schema.MfaProps, enroll bool, now time.Time) error {
	id, err := fileChallenge(c.Context(), db, schema.LoginChallenge{
		Kind: KindMfa, Subject: user.Owner + "/" + user.Name, Payload: proven, Offered: offeredTypes(allow), Enroll: enroll, Purpose: purposeOf(c),
	}, challengeTTL, now)
	if err != nil {
		return err
	}
	SetChallenge(c, id)
	if allow == nil {
		allow = []*schema.MfaProps{}
	}
	// data is the STRING "NextMfa"; data2 carries the factors. No code is minted
	// here — that is the whole point of the gate.
	return httpx.Ok(c, NextMfa, allow)
}

// passwordGate diverts a sign-in when user.NeedUpdatePassword is set: mints a
// short-lived KindPasswordChange challenge so the user sets a fresh password via
// PUT /v1/iam/password before any session or token is issued.
func passwordGate(c *zip.Ctx, db orm.DB, user *schema.User, form *loginForm, now time.Time) (bool, error) {
	if user == nil || !user.NeedUpdatePassword {
		return false, nil
	}
	return true, mintPasswordChangeResponse(c, db, user, passwordChangePayload{
		Source: "login",
		Login:  sanitizeEnrollForm(form),
	}, now)
}

func mintPasswordChangeResponse(c *zip.Ctx, db orm.DB, user *schema.User, payload passwordChangePayload, now time.Time) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	id, err := mintChallenge(c.Context(), db, KindPasswordChange, user.Owner+"/"+user.Name, string(raw), nil, enrollTTL, now, sessions.Since(c.Fiber()))
	if err != nil {
		return err
	}
	SetChallengeTTL(c, id, enrollTTL)
	return httpx.Ok(c, NeedUpdatePassword, map[string]any{
		"challenge": id,
		"expiresIn": int(enrollTTL / time.Second),
	})
}

// mintEnrollResponse mints a KindEnroll challenge, sets the challenge cookie,
// and answers RequiredMfa with data2 carrying the enrollment challenge metadata.
func mintEnrollResponse(c *zip.Ctx, db orm.DB, user *schema.User, methods []string, payload enrollPayload, now time.Time) error {
	var err error
	if payload.Held, err = heldFactors(c.Context(), db, user); err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	id, err := mintChallenge(c.Context(), db, KindEnroll, user.Owner+"/"+user.Name, string(raw), methods, enrollTTL, now, sessions.Since(c.Fiber()))
	if err != nil {
		return err
	}
	SetChallengeTTL(c, id, enrollTTL)
	return httpx.Ok(c, RequiredMfa, map[string]any{
		"challenge": id,
		"methods":   methods,
		"expiresIn": int(enrollTTL / time.Second),
	})
}

// nothingToAsk decides a sign-in whose allow-list came out empty, which is THREE
// different situations that must not collapse into one — the old `return false` waved
// all three through:
//
//   - the account claims a factor it does not hold. Enabled() reads PreferredMfaType,
//     so such a row says "MFA is on" and offers nothing to ask for; passing it through
//     required the password alone. Enrollment is the answer, the same answer an
//     org-required-but-unenrolled factor gets.
//   - every factor the account holds needs a code and none can be sent right now (no
//     notify bound, no address on file). Fail CLOSED: a factor that cannot be served
//     is not a factor that can be waived.
//   - the first credential already WAS the account's only factor — an emailed code
//     answering an email-only account. Nothing further is owed, so the caller mints.
//
// Reports the same (gated, err) the gate does, so the third case can hand the sign-in
// back rather than answering it. Returning "gated, no answer written" here left the
// request hanging on an empty 200.
func nothingToAsk(c *zip.Ctx, db orm.DB, user *schema.User, verificationType string, form *loginForm, now time.Time) (bool, error) {
	for _, t := range factor.Held(user) {
		if t != verificationType {
			if recoveryOnly(user, errUnanswerable) {
				return true, holdFor(c, db, user, verificationType, nil, false, now)
			}
			return true, httpx.Err(c, errUnanswerable.Error())
		}
	}
	if !factor.Has(user, user.PreferredMfaType) {
		if user.PreferredMfaType == factor.WebAuthn {
			if n, err := factor.PasskeyCount(c.Context(), db, user); err != nil {
				return true, err
			} else if n > 0 {
				return false, nil
			}
		}
		return true, mintEnrollResponse(c, db, user, []string{factor.App, factor.WebAuthn}, enrollPayload{
			Source: "login",
			Login:  sanitizeEnrollForm(form),
		}, now)
	}
	return false, nil
}

// allowList is the factors a challenge may be answered with: held by the account,
// not the one the caller just used, and ANSWERABLE — a delivered factor with no
// address on file, or with nothing bound to send it, can never be verified, and
// offering it strands the sign-in on a screen waiting for a message that is not
// coming. It is the same rule the login descriptor applies to the code-sign-in
// button: never offer a code the server cannot send.
//
// Each carries the org's remember window so the client can offer "don't ask again".
func allowList(user *schema.User, org *schema.Organization, verificationType string) []*schema.MfaProps {
	return allowListFor(user, org, verificationType, false, false)
}

func allowListFor(user *schema.User, org *schema.Organization, verificationType string, strongOnly, hasPasskey bool) []*schema.MfaProps {
	hours := 0
	if org != nil {
		hours = org.MfaRememberInHours
	}
	byType := make(map[string]*schema.MfaProps, 4)
	for _, p := range factor.AllProps(user) {
		if !p.Enabled || p.MfaType == verificationType {
			continue
		}
		if strongOnly && p.MfaType != factor.App && p.MfaType != factor.SMS {
			continue
		}
		if factor.Delivered(p.MfaType) && (factor.Destination(user, p.MfaType) == "" || !otp.DeliveryConfigured()) {
			continue
		}
		p.MfaRememberInHours = hours
		byType[p.MfaType] = p
	}
	if hasPasskey && verificationType != factor.WebAuthn {
		byType[factor.WebAuthn] = &schema.MfaProps{
			MfaType:            factor.WebAuthn,
			Enabled:            true,
			IsPreferred:        user != nil && user.PreferredMfaType == factor.WebAuthn,
			MfaRememberInHours: hours,
		}
	}
	// A hidden factor is dropped only while another remains, so a policy can never
	// leave an account with nothing to answer its second step with.
	for _, t := range factor.Types {
		if _, held := byType[t]; held && len(byType) > 1 && factor.Hidden(org, user, t) {
			delete(byType, t)
		}
	}
	order := []string{factor.WebAuthn, factor.App, factor.SMS, factor.Email}
	allow := make([]*schema.MfaProps, 0, len(byType))
	if user != nil && user.PreferredMfaType != "" {
		if p, ok := byType[user.PreferredMfaType]; ok {
			p.IsPreferred = true
			allow = append(allow, p)
			delete(byType, user.PreferredMfaType)
		}
	}
	for _, t := range order {
		if p, ok := byType[t]; ok {
			allow = append(allow, p)
		}
	}
	if len(allow) == 1 {
		allow[0].IsPreferred = true
	}
	return allow
}

// offeredTypes names the factors an allow-list offers, which is what the challenge
// row records and the finish checks an answer against.
func offeredTypes(allow []*schema.MfaProps) []string {
	types := make([]string, 0, len(allow))
	for _, p := range allow {
		types = append(types, p.MfaType)
	}
	return types
}

// deliver sends the code for the one delivered factor this challenge will be
// answered with, and returns the factors still on offer.
//
// The target is the account's PREFERRED factor when that is a delivered one still on
// offer, else the first delivered factor on offer — so the ordinary case sends over
// the channel the person chose (which is the one a picker defaults to), and a sign-in
// that already used that channel — an emailed code on an account that prefers email —
// falls through to the other one. An authenticator-only offer sends nothing: TOTP
// needs no message.
//
// Before this, the gate answered NextMfa and delivered NOTHING. There was no send
// step anywhere on the challenge path, and the only send endpoint made the caller
// name the destination — which is the one thing a second factor must not take from
// the request. So a texted or emailed second factor could not be completed at all.
//
// A send that FAILS drops its factor from the offer rather than leaving it there.
// Offering a code nobody will receive is the {status:"ok"} lie one layer in: the
// screen asks for a number that will never arrive, and the person cannot tell that
// from having mistyped it.
func deliver(c *zip.Ctx, db orm.DB, user *schema.User, allow []*schema.MfaProps, now time.Time) []*schema.MfaProps {
	return deliverOver(c, db, user, allow, "", now)
}

// deliveredOver is the factor a code goes over: target when the offer holds it and
// it is one that is delivered, else the account's preference, else the first on
// offer. "" when the offer holds none.
func deliveredOver(user *schema.User, allow []*schema.MfaProps, target string) string {
	first := ""
	for _, p := range allow {
		switch {
		case !factor.Delivered(p.MfaType):
		case p.MfaType == target:
			return target
		case first == "" || p.MfaType == user.PreferredMfaType:
			first = p.MfaType
		}
	}
	return first
}

// deliverOver is deliver with the delivered factor CHOSEN: target names the
// factor to send over, or "" for the account's preference. A target that is not
// a delivered factor on offer is not honoured — the offer is the gate's, never the
// request's — and the preference is used instead.
//
// The answer is a COPY of the offer with Sent marked on the factor whose code
// went out, so the screen can say which code exists instead of guessing from the
// preference. Copies, because the offer's entries are the account's own factor
// rows and an answer-time mark must never be written back.
func deliverOver(c *zip.Ctx, db orm.DB, user *schema.User, allow []*schema.MfaProps, target string, now time.Time) []*schema.MfaProps {
	target = deliveredOver(user, allow, target)
	out := make([]*schema.MfaProps, 0, len(allow))
	for _, p := range allow {
		cp := *p
		cp.Sent = false
		if factor.Delivered(p.MfaType) {
			cp.Destination = mask(p.MfaType, factor.Destination(user, p.MfaType))
		}
		out = append(out, &cp)
	}
	if target == "" {
		return out
	}
	dest := factor.Destination(user, target)
	// Asked again inside the resend interval, the code already out is the code to
	// enter: that factor stays on offer, and it is the one that was sent.
	if err := otp.IssueFor(c.Context(), db, purposeOf(c), user.Owner, dest, c.Fiber().IP(), user, now); err == nil || errors.Is(err, otp.ErrTooSoon) {
		for _, p := range out {
			if p.MfaType == target {
				p.Sent = true
			}
		}
		return out
	}
	kept := make([]*schema.MfaProps, 0, len(out))
	for _, p := range out {
		if p.MfaType != target {
			kept = append(kept, p)
		}
	}
	return kept
}

// finishChallenge dispatches an outstanding login challenge: a KindEnroll
// challenge completes sign-in ONLY after the user has enrolled and verified
// their required 2FA factor; a KindPasswordChange challenge completes sign-in
// ONLY after PUT /v1/iam/password has cleared NeedUpdatePassword; a KindMfa
// challenge verifies the second factor.
func finishChallenge(c *zip.Ctx, db orm.DB, id string, f loginForm) error {
	now := nowFunc()
	if _, err := PeekChallenge(c.Context(), db, id, KindEnroll, now); err == nil {
		return finishEnroll(c, db, id, f)
	}
	if _, err := PeekChallenge(c.Context(), db, id, KindPasswordChange, now); err == nil {
		return finishPasswordChange(c, db, id, f)
	}
	return finishMfa(c, db, id, f)
}

var (
	errEnrollIncomplete         = errors.New("two-factor authentication must be enrolled first")
	errPasswordChangeIncomplete = errors.New("password must be updated before signing in")
)

// finishPasswordChange atomically burns a completed KindPasswordChange
// challenge and completes the original sign-in.
func finishPasswordChange(c *zip.Ctx, db orm.DB, id string, f loginForm) error {
	ctx := c.Context()
	now := nowFunc()

	var user *schema.User
	var p passwordChangePayload
	var proved int64
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		ch, err := orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if orm.IsNotFound(err) {
			return ErrChallenge
		}
		if err != nil {
			return Unanswered("challenge", err)
		}
		if ch.Used || ch.Kind != KindPasswordChange || now.Unix() > ch.ExpireIn {
			return ErrChallenge
		}
		if ch.Payload != "" {
			if err := json.Unmarshal([]byte(ch.Payload), &p); err != nil {
				return ErrChallenge
			}
		}
		if p.Source != "" && p.Source != "login" {
			return ErrChallenge
		}
		if !p.Done {
			return errPasswordChangeIncomplete
		}
		owner, name, ok := strings.Cut(ch.Subject, "/")
		if !ok || owner == "" || name == "" {
			return ErrChallenge
		}
		u, err := store.GetUserByName(ctx, tx, owner, name)
		if err != nil || u == nil || u.IsForbidden || u.IsDeleted || u.Machine() {
			return ErrChallenge
		}
		if u.NeedUpdatePassword {
			return errPasswordChangeIncomplete
		}
		ch.Used, proved = true, ch.Proved
		if err := ch.UpdateCtx(ctx); err != nil {
			return err
		}
		user = u
		return nil
	})
	if err != nil {
		return parkedError(c, err)
	}
	ClearChallenge(c)
	sessions.SetSince(c.Fiber(), proved)

	resumeForm := f
	if p.Login != nil {
		resumeForm = *p.Login
	}
	return loginGrant(c, db, user, resumeForm)
}

// parkedError answers a parked sign-in that could not be finished: what became
// of the write, the challenge's own refusal, or nothing about the store.
func parkedError(c *zip.Ctx, err error) error {
	if IsUnanswered(err) && !httpx.Unconfirmed(err) {
		return httpx.Write(c, Unavailable())
	}
	if errors.Is(err, ErrChallenge) || errors.Is(err, errPasswordChangeIncomplete) || errors.Is(err, errEnrollIncomplete) {
		return httpx.Err(c, err.Error())
	}
	if a := httpx.Unwritten(err); a != nil {
		return httpx.Write(c, a)
	}
	slog.Error("iam: a parked sign-in was not finished", "err", err)
	return httpx.Err(c, "that could not be completed; try again")
}

// finishEnroll atomically burns a completed KindEnroll challenge and finishes
// the original sign-in. It fails closed — without burning the challenge — if
// the user has not yet enrolled and verified a required 2FA factor.
func finishEnroll(c *zip.Ctx, db orm.DB, id string, f loginForm) error {
	ctx := c.Context()
	now := nowFunc()

	var user *schema.User
	var p enrollPayload
	var proved int64
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		ch, err := orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if orm.IsNotFound(err) {
			return ErrChallenge
		}
		if err != nil {
			return Unanswered("challenge", err)
		}
		if ch.Used || ch.Kind != KindEnroll || now.Unix() > ch.ExpireIn {
			return ErrChallenge
		}
		if ch.Payload != "" {
			if err := json.Unmarshal([]byte(ch.Payload), &p); err != nil {
				return ErrChallenge
			}
		}
		if p.Source != "" && p.Source != "login" {
			return ErrChallenge
		}
		if !p.Enrolled {
			return errEnrollIncomplete
		}
		owner, name, ok := strings.Cut(ch.Subject, "/")
		if !ok || owner == "" || name == "" {
			return ErrChallenge
		}
		u, err := store.GetUserByName(ctx, tx, owner, name)
		if err != nil || u == nil || u.IsForbidden || u.IsDeleted || u.Machine() {
			return ErrChallenge
		}
		org, err := store.GetOrganizationByName(ctx, tx, u.Owner)
		if err != nil {
			return err
		}
		needs, err := factor.NeedsEnroll(ctx, tx, org, u)
		if err != nil {
			return err
		}
		if needs {
			return errEnrollIncomplete
		}
		ch.Used, proved = true, ch.Proved
		if err := ch.UpdateCtx(ctx); err != nil {
			return err
		}
		user = u
		return nil
	})
	if err != nil {
		return parkedError(c, err)
	}
	ClearChallenge(c)
	sessions.SetSince(c.Fiber(), proved)

	resumeForm := f
	if p.Login != nil {
		resumeForm = *p.Login
	}
	if gated, err := passwordGate(c, db, user, &resumeForm, nowFunc()); err != nil {
		return httpx.Err(c, err.Error())
	} else if gated {
		return nil
	}
	return loginGrant(c, db, user, resumeForm)
}

// resendMfa sends a delivered factor's code for an OPEN KindMfa challenge again
// — over the factor the body names when it is a delivered factor on offer (so a
// person whose text never arrives can ask for the email instead), else the one the
// gate chose — and answers NextMfa with the offer as it now stands.
//
// The challenge is peeked, never taken: nothing is proven and nothing is spent, so
// the code that arrives still answers the same challenge through finishMfa. The
// account comes from the challenge's subject, never from the body, for the same
// reason the finish reads it there. The offer is rebuilt from the challenge's own
// list — the factors the gate offered when it held the sign-in — so a resend can
// never widen what was offered; deliver then drops the factor whose send failed,
// exactly as the gate does, and a code already in flight keeps it.
//
// Before this there was no way to ask for the code again: a text that never
// arrived left the person on a screen that said one had been sent, with nothing
// to do but start over.
func resendMfa(c *zip.Ctx, db orm.DB, id string, over string) error {
	ctx := c.Context()
	now := nowFunc()
	ch, err := held(ctx, db, id, now)
	if err != nil || ch.Kind != KindMfa {
		return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
	}
	user, err := subject(ctx, db, ch)
	if err != nil {
		return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
	}
	c.Fiber().Locals(purposeKey, ch.Purpose) // its next code is for what its first was
	offered := make(map[string]bool, len(ch.Offered))
	for _, t := range ch.Offered {
		offered[t] = true
	}
	allow := make([]*schema.MfaProps, 0, len(ch.Offered))
	for _, p := range factor.AllProps(user) {
		if offered[p.MfaType] {
			allow = append(allow, p)
		}
	}
	// A new code is charged to the sign-in; the one already out is not.
	if target := deliveredOver(user, allow, over); target != "" {
		if _, retry := otp.Outstanding(ctx, db, ch.Purpose, user.Owner, factor.Destination(user, target), now); retry <= 0 {
			if _, err := countSend(ctx, db, id, now); err != nil {
				return httpx.Err(c, err.Error())
			}
		}
	}
	allow = deliverOver(c, db, user, allow, over, now)
	if len(allow) == 0 {
		return httpx.Err(c, "a second factor is required and its code could not be sent")
	}
	return httpx.Ok(c, NextMfa, allow)
}

// finishMfa answers an outstanding challenge. The user is loaded from the
// CHALLENGE's subject — never from the request — so a body naming another account
// cannot redirect the ceremony. The right answer spends the challenge, so a passcode
// replayed against the same id loses; a wrong one may be tried again (answerHeld). On success it completes the ORIGINAL sign-in
// through the same loginGrant every other path uses, so a second factor over a
// device approval reaches approveDevice, not a token.
func finishMfa(c *zip.Ctx, db orm.DB, id string, f loginForm) error {
	if same, err := finishesWhereItBegan(c.Context(), db, id, f); err != nil {
		return httpx.Write(c, answerUnread("client", err))
	} else if !same {
		return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
	}
	ch, user, err := answerHeld(c, db, id, KindMfa, f.MfaType, f.Passcode, f.RecoveryCode)
	if err != nil || user == nil {
		return err
	}
	if done, err := enrollAfterProof(c, db, user, ch, enrollPayload{Source: "login", Login: sanitizeEnrollForm(&f)}, nowFunc()); done || err != nil {
		return err
	}

	// A browser remembered is asked for no second factor at any application, so one
	// that signed in through somebody else's is not.
	if f.EnableMfaRemember && ch.Purpose == "" {
		if err := remember(c, db, user); err != nil {
			return httpx.Err(c, err.Error())
		}
	}
	if gated, err := passwordGate(c, db, user, &f, nowFunc()); err != nil {
		return httpx.Err(c, err.Error())
	} else if gated {
		return nil
	}
	return loginGrant(c, db, user, f)
}

// proveFactor verifies ONE second factor against a challenge. It is the one
// implementation, shared by the password gate's finish and the federated resume —
// there were two, and they had already drifted: the password path accepted a
// delivered code and the federated path refused it, so an account holding only an
// emailed or texted factor could answer one login and not the other.
//
// A nil return means the factor is proven. A refusal is the message to return; any
// other error is the store's, and nothing was decided. recovery is the stored code
// the presented one matched (factor.MatchRecovery), "" for none.
//
// It neither counts nor spends: answerHeld does both, in the transaction db is and
// under the account's lock, and bounds wrong answers per sign-in (maxTries) and per
// account (maxMisses). A delivered code carries its own counter besides (otp.Consume
// spends the record after five misses).
func proveFactor(ctx context.Context, db orm.DB, user *schema.User, ch *schema.LoginChallenge, mfaType, passcode, recovery string) error {
	switch {
	case passcode != "":
		// Answer only what the challenge OFFERED. Checking merely that the answering
		// factor differs from the one already proven was not enough: it let an
		// authenticator-only account be passed with an emailed code, so a deliberate
		// choice of TOTP silently degraded to possession of a mailbox — the exact threat
		// TOTP is chosen to survive.
		if !offers(ch, mfaType) {
			return wrongAnswer("invalid multi-factor authentication type")
		}
		switch mfaType {
		case factor.App:
			step, ok := factor.Step(user.TotpSecret, passcode, time.Now())
			if ok {
				spent, err := spentStep(ctx, db, ch.Subject, step)
				if err != nil {
					return err
				}
				ok = !spent
			}
			if !ok {
				return wrongAnswer("the multi-factor authentication code is incorrect")
			}
			ch.Step = step
		case factor.SMS, factor.Email:
			// A texted or emailed second factor is a delivered code, verified by the same
			// one-time machinery a code SIGN-IN uses: spent on success, counted on a miss.
			//
			// The destination is the account's OWN stored address and never anything off
			// the request. Letting the caller name it would turn the second factor inside
			// out: an attacker holding a first factor could have the code sent to an
			// address they control and answer their own challenge.
			ok, err := otp.ConsumeFor(ctx, db, ch.Purpose, user, factor.Destination(user, mfaType), passcode, nowFunc())
			if err != nil {
				return err
			}
			if !ok {
				return wrongAnswer("the multi-factor authentication code is incorrect")
			}
		default:
			return wrongAnswer("invalid multi-factor authentication type")
		}
	default:
		// A recovery code is one-time: the hit is removed and the row written whether or
		// not the rest of the sign-in succeeds, so a code cannot be spent twice. It is
		// answerable against ANY challenge — it is the way back in when no offered factor
		// can be produced, which is the whole reason it exists.
		if !factor.SpendRecovery(user, recovery) {
			return wrongAnswer("the recovery code is incorrect")
		}
		if err := factor.Save(ctx, db, user); err != nil {
			return err
		}
	}
	return nil
}

// wrongAnswer is a wrong answer, as the person is told it.
type wrongAnswer string

func (r wrongAnswer) Error() string { return string(r) }

// offers reports whether the challenge was minted offering mfaType. The offer is
// read from the CHALLENGE ROW, not recomputed: the factors are decided once, when
// the sign-in is held, and an answer is checked against that decision — so a change
// to the account between the hold and the answer cannot widen what may answer it.
func offers(ch *schema.LoginChallenge, mfaType string) bool {
	if mfaType == "" {
		return false
	}
	for _, t := range ch.Offered {
		if t == mfaType {
			return true
		}
	}
	return false
}

// "Don't ask again on this browser" is a BEARER TOKEN, held by the browser that
// answered the factor, whose digest is on the account. Possession of the token is the
// proof; the deadline bounds it.
//
// It was a deadline alone, which is account-wide: a factor proven in one browser
// skipped the factor in EVERY browser, including one an attacker holding the password
// had just opened. Their own test showed it — a brand-new request carrying nothing
// minted a code — and the blast radius was only zero because every live organization
// leaves MfaRememberInHours at 0, which also meant the client's "don't ask again"
// checkbox silently did nothing.
//
// The token needs no signature: it is 256 bits of crypto/rand compared against a
// stored digest, the same shape as a recovery code and as the challenge id. There is
// no second auth scheme here, and nothing to verify but equality.
//
// `__Host-`, so no sibling of the sign-in origin can plant one (challengeCookie).
const rememberCookie = "__Host-hanzo_mfa_remember"

// mintRemember returns a fresh remember token for the browser and the digest to
// store. The clear value leaves in a cookie and is never persisted.
func mintRemember() (token, digest string, err error) {
	token, err = newOpaqueToken()
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

// setRemember writes the remember token for this browser to return, expiring exactly
// when the account's window closes.
func setRemember(c *zip.Ctx, token string, window time.Duration) {
	c.Fiber().Cookie(&fiber.Cookie{
		Name:     rememberCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(window / time.Second),
		HTTPOnly: true,
		Secure:   true,
		SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// remembered reports whether THIS browser's "don't ask again" window is still open:
// the account's deadline is in the future AND the request carries the token that
// opened it. An unparsable, empty or mismatched value is not a skip — this fails
// CLOSED, to the challenge.
func remembered(c *zip.Ctx, user *schema.User, now time.Time) bool {
	if user.MfaRememberDeadline == "" || user.MfaRememberDigest == "" {
		return false
	}
	deadline, err := time.Parse(time.RFC3339, user.MfaRememberDeadline)
	if err != nil || !deadline.After(now) {
		return false
	}
	token := c.Fiber().Cookies(rememberCookie)
	if token == "" {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(user.MfaRememberDigest)) == 1
}

// remember opens the "don't ask again" window for the browser that just answered the
// factor: now + the ORG's MfaRememberInHours, and a fresh token in that browser.
//
// A zero window — every live organization today — yields a deadline already in the
// past, so the gate keeps challenging. That is the shipped behavior and it is
// preserved: turning a zero into "forever" would silently disable the factor for
// every tenant.
func remember(c *zip.Ctx, db orm.DB, user *schema.User) error {
	ctx := c.Context()
	org, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err != nil {
		return err
	}
	hours := 0
	if org != nil {
		hours = org.MfaRememberInHours
	}
	token, digest, err := mintRemember()
	if err != nil {
		return err
	}
	window := time.Duration(hours) * time.Hour
	// Written with the SAME format `remembered` parses — a mismatch here is a
	// permanent skip or a permanent challenge, silently.
	// A remembered device skips the second factor, so an account that ended its
	// sign-ins since the proof remembers none.
	_, err = updateUser(ctx, db, user.Owner, user.Name, func(tx orm.DB, fresh *schema.User) error {
		if err := holdAccount(ctx, tx, user.Owner+"/"+user.Name, sessions.Since(c.Fiber())); err != nil {
			return err
		}
		fresh.MfaRememberDeadline = nowFunc().UTC().Add(window).Format(time.RFC3339)
		fresh.MfaRememberDigest = digest
		return nil
	})
	if err != nil {
		return err
	}
	setRemember(c, token, window)
	return nil
}
