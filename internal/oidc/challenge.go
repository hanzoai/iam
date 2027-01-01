// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"hanzo.ai/orm"
	fiber "zap-proto.io/fiber/v3"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The login-challenge lifecycle: the ONE primitive for a sign-in that has proven
// one thing and must prove another before a token exists. The MFA gate mints one
// when a password verifies but the second factor is outstanding; the matching
// finish takes it.
//
// v1 keeps this in a beego cookie session; v2 has no key/value session store, so
// the state is a server-side row (schema.LoginChallenge) and the client holds only
// its opaque id. It is a SIBLING of Token, never a Token with borrowed fields:
// /token resolves a grant by Code, so a challenge filed there would sit on the
// redemption path wearing a fictional Application.

// challengeTTL bounds a half-finished ceremony. Five minutes is the authorization
// code's own bound — long enough to read a code off a phone, short enough that an
// abandoned challenge is not a standing key to an account whose password is
// already known.
const challengeTTL = 5 * time.Minute

// enrollTTL bounds a mandatory-2FA enrollment ceremony — long enough to install
// an authenticator app or tap a passkey, short enough that an abandoned sign-in
// is never a standing credential.
const enrollTTL = 10 * time.Minute

// The challenge kinds. Each names the proof still outstanding, and a taker demands
// its own kind: a challenge minted for one purpose must never satisfy another.
const (
	KindMfa        = "mfa"
	KindFederation = "federation"
	// KindEnroll is a tightly scoped, short-lived enrollment-only challenge minted
	// when a user subject to mandatory 2FA authenticates with their primary factor
	// but has not yet enrolled a required second factor. It permits ONLY calling
	// the MFA setup/enable endpoints or WebAuthn passkey registration, and only
	// after verifying their first 2FA factor can it be redeemed for a full grant.
	KindEnroll = "mfa-enroll"
	// KindPasswordChange is a short-lived challenge minted when a user with
	// NeedUpdatePassword=true finishes primary auth + 2FA and must set a fresh
	// password via PUT /v1/iam/password before any session or token is issued.
	KindPasswordChange = "password-change"
	// The two WebAuthn ceremonies (webauthn.go). They are separate kinds because
	// they prove different things and must never substitute for one another: a
	// challenge minted to ENROLL a passkey, answered as a SIGN-IN, would be a
	// sign-in nobody authenticated.
	KindRegister = "webauthn-register"
	KindAssert   = "webauthn-assert"
	// A SuperAdmin's impersonation hint (impersonate.go): the subject is the
	// person to sign in as, the payload the operator, application and reason.
	KindImpersonate = "impersonate"
	// KindWorkloadJTI records a consumed single-use workload assertion jti
	// (workload.go). Stored with Used=true and ExpireIn set to the assertion's
	// expiry + skew leeway so concurrent or repeated exchanges with the same jti
	// fail closed while expired rows are swept automatically.
	KindWorkloadJTI = "workload-jti"
)

// ErrChallenge is the ONE opaque failure for every way a challenge can be refused
// — unknown, expired, spent, or the wrong kind. They collapse to one answer so a
// prober cannot tell a spent challenge from a forged one.
var ErrChallenge = errors.New("the multi-factor session has expired")

// challengeOwner files every challenge under the reserved admin org. A challenge
// is the authorization server's own state, not a tenant record: it is never
// listed, never served by an entity route, and its subject is the only tenancy
// that matters (and rides inside it, verified).
const challengeOwner = "admin"

// MintChallenge persists a fresh challenge for subject ("owner/name") and returns
// its opaque id. payload is the kind's own state — the just-used verification type
// for the MFA gate; offered is the set of second factors that may answer it. now is
// injected for testability.
func MintChallenge(ctx context.Context, db orm.DB, kind, subject, payload string, offered []string, now time.Time) (string, error) {
	return MintChallengeTTL(ctx, db, kind, subject, payload, offered, challengeTTL, now)
}

// MintChallengeTTL persists a fresh challenge with an explicit lifetime ttl.
func MintChallengeTTL(ctx context.Context, db orm.DB, kind, subject, payload string, offered []string, ttl time.Duration, now time.Time) (string, error) {
	return mintChallenge(ctx, db, kind, subject, payload, offered, ttl, now, now.Unix())
}

// mintChallenge is MintChallengeTTL for a person proven at proved, which is
// before now when this parks what an earlier parked sign-in resumed.
func mintChallenge(ctx context.Context, db orm.DB, kind, subject, payload string, offered []string, ttl time.Duration, now time.Time, proved int64) (string, error) {
	return fileChallenge(ctx, db, schema.LoginChallenge{Kind: kind, Subject: subject, Payload: payload, Offered: offered, Proved: proved}, ttl, now)
}

func fileChallenge(ctx context.Context, db orm.DB, ch schema.LoginChallenge, ttl time.Duration, now time.Time) (string, error) {
	id, err := newOpaqueToken()
	if err != nil {
		return "", err
	}
	c := orm.New[schema.LoginChallenge](db)
	c.Owner = challengeOwner
	c.Name = id
	c.CreatedTime = now.UTC().Format(time.RFC3339)
	c.Kind = ch.Kind
	c.Subject = ch.Subject
	c.Payload = ch.Payload
	c.Offered = ch.Offered
	c.Enroll = ch.Enroll
	c.Purpose = ch.Purpose
	c.ExpireIn = now.Add(ttl).Unix()
	c.Proved = cmp.Or(ch.Proved, now.Unix())
	c.SetId(challengeOwner + "/" + id)
	if err := c.CreateCtx(ctx); err != nil {
		return "", err
	}
	store.Reap(ctx, db, "login_challenges", now)
	return id, nil
}

// PeekChallenge loads a live (unspent, unexpired, matching-kind) challenge
// without burning it. Used across multi-step enrollment ceremonies (initiate ->
// enable -> login completion).
func PeekChallenge(ctx context.Context, db orm.DB, id, kind string, now time.Time) (*schema.LoginChallenge, error) {
	if id == "" || strings.Contains(id, ".") {
		return nil, ErrChallenge
	}
	c, err := orm.Get[schema.LoginChallenge](db, challengeOwner+"/"+id)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChallenge, Unanswered("challenge", err))
	}
	if c.Used || c.Kind != kind || now.Unix() > c.ExpireIn {
		return nil, ErrChallenge
	}
	return c, nil
}

// UpdateChallengePayload atomically updates a live challenge's payload under a
// row lock without burning it.
func UpdateChallengePayload(ctx context.Context, db orm.DB, id, kind string, now time.Time, fn func(*schema.LoginChallenge) error) error {
	if id == "" || strings.Contains(id, ".") {
		return ErrChallenge
	}
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		c, err := orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if err != nil {
			return ErrChallenge
		}
		if c.Used || c.Kind != kind || now.Unix() > c.ExpireIn {
			return ErrChallenge
		}
		if err := fn(c); err != nil {
			return err
		}
		return c.UpdateCtx(ctx)
	})
}

// TakeChallenge resolves and atomically SPENDS a challenge of the given kind,
// returning it. The find-and-burn runs inside a GetForUpdate transaction — the row
// lock is held from the read through the Used=true write — so two concurrent
// finishMfa calls on ONE captured passcode cannot both observe Used=false and both
// win: the loser blocks until the winner commits, then reads it spent. A plain
// Get→set→Update would leave a window in which both pass the used check (the F-D1
// lost-update/TOCTOU class); this is the same guard as the wallet challenge burn
// (internal/wallet/store.go). The caller gets the subject from the returned row and
// nowhere else — never from a request parameter, so a body naming another user
// cannot redirect the ceremony.
//
// Every refusal — unknown, expired, spent, wrong kind, or a transient store fault —
// collapses to ErrChallenge, so a prober cannot tell them apart.
func TakeChallenge(ctx context.Context, db orm.DB, id, kind string, now time.Time) (*schema.LoginChallenge, error) {
	if id == "" {
		return nil, ErrChallenge
	}
	var out *schema.LoginChallenge
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		c, err := orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if err != nil {
			return ErrChallenge // unknown id (ErrNotFound) or a transient read fault
		}
		if c.Used || c.Kind != kind || now.Unix() > c.ExpireIn {
			return ErrChallenge // spent, wrong kind, or expired
		}
		c.Used = true
		if err := c.UpdateCtx(ctx); err != nil {
			return ErrChallenge
		}
		out = c
		return nil
	})
	if err != nil {
		return nil, ErrChallenge
	}
	return out, nil
}

// challengeCookie carries the challenge id to the client exactly the way v1 carries
// its beego session: a host-only, HttpOnly cookie the browser returns on the
// finishing request. Script cannot read it; it is bound to the ceremony's own
// short life.
//
// `__Host-`, as the session and the federation binding are: a sign-in origin with
// sibling hosts (hanzo.ai) would otherwise let one of them plant a challenge id of
// its own, scoped to a longer path, ahead of the real one in every later request.
const challengeCookie = "__Host-hanzo_challenge"

// SetChallenge writes the challenge id for the finishing request to return.
// HttpOnly keeps script out of it; SameSite=Lax lets the portal's own POST carry
// it while refusing a cross-site one; the MaxAge matches the row's TTL so the
// browser forgets it exactly when the server does.
func SetChallenge(c *zip.Ctx, id string) {
	SetChallengeTTL(c, id, challengeTTL)
}

// SetChallengeTTL writes the challenge cookie with an explicit lifetime ttl.
func SetChallengeTTL(c *zip.Ctx, id string, ttl time.Duration) {
	c.Fiber().Cookie(&fiber.Cookie{
		Name:     challengeCookie,
		Value:    id,
		Path:     "/",
		MaxAge:   int(ttl / time.Second),
		HTTPOnly: true,
		Secure:   true,
		SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// ClearChallenge expires the cookie once its challenge is spent, so a finished
// ceremony leaves nothing behind to replay.
func ClearChallenge(c *zip.Ctx) {
	c.Fiber().Cookie(&fiber.Cookie{
		Name:     challengeCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HTTPOnly: true,
		Secure:   true,
		SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// ReadChallenge returns the challenge id a finishing request presents: the body
// field when one is given (an SDK holding no cookie jar), else the cookie the
// browser returned. ONE function, ONE precedence — the id is the bearer of the
// ceremony either way, and the row it names is single-use, short-lived, and
// carries its own subject, so neither source can widen what it proves.
func ReadChallenge(c *zip.Ctx, fromBody string) string {
	if fromBody != "" {
		return fromBody
	}
	return c.Fiber().Cookies(challengeCookie)
}

// enrollPayload is the server-pinned state carried by a KindEnroll challenge.
// It remembers the original non-credential authorize request and whether a
// strong 2FA factor was actually enrolled and verified during THIS ceremony.
type enrollPayload struct {
	Source   string           `json:"source"`             // "login" | "federation"
	Login    *loginForm       `json:"login,omitempty"`    // sanitized authorize passthrough (no password/code)
	Fed      *fedResumeParams `json:"fed,omitempty"`      // original federated authorize params
	Enrolled bool             `json:"enrolled,omitempty"` // set true only after verified factor enrollment
	Held     []string         `json:"held,omitempty"`     // the factors the account held when this was issued
}

// sanitizeEnrollForm strips all credential fields from f, preserving only the
// OAuth/device grant routing parameters needed to finish sign-in after enrollment.
func sanitizeEnrollForm(f *loginForm) *loginForm {
	if f == nil {
		return nil
	}
	return &loginForm{
		Application:         f.Application,
		Organization:        f.Organization,
		Type:                f.Type,
		UserCode:            f.UserCode,
		Deny:                f.Deny,
		ClientId:            f.ClientId,
		RedirectUri:         f.RedirectUri,
		State:               f.State,
		Scope:               f.Scope,
		Nonce:               f.Nonce,
		CodeChallenge:       f.CodeChallenge,
		CodeChallengeMethod: f.CodeChallengeMethod,
		Resource:            f.Resource,
	}
}

type enrollCtxKey struct{}

// WithEnrollChallenge attaches a verified KindEnroll challenge to ctx.
func WithEnrollChallenge(ctx context.Context, ch *schema.LoginChallenge) context.Context {
	return context.WithValue(ctx, enrollCtxKey{}, ch)
}

// EnrollChallengeFrom returns the KindEnroll challenge attached to ctx, or nil.
func EnrollChallengeFrom(ctx context.Context) *schema.LoginChallenge {
	ch, _ := ctx.Value(enrollCtxKey{}).(*schema.LoginChallenge)
	return ch
}

// EnrollOffers reports whether ch permits enrolling mfaType.
func EnrollOffers(ch *schema.LoginChallenge, mfaType string) bool {
	return ch != nil && offers(ch, mfaType)
}

// ResolveEnrollChallenge authenticates an enrollment-only challenge token from
// Authorization: Bearer <id>, X-MFA-Challenge, a non-forgeable challenge cookie,
// or the JSON body's "challenge" field. The returned user is always resolved
// from ch.Subject on the server — never from any request parameter.
func ResolveEnrollChallenge(c *zip.Ctx, db orm.DB) (*schema.User, *schema.LoginChallenge, error) {
	ctx := c.Context()
	now := nowFunc()
	id := enrollTokenFrom(c)
	if id == "" {
		return nil, nil, ErrChallenge
	}
	ch, err := PeekChallenge(ctx, db, id, KindEnroll, now)
	if err != nil {
		return nil, nil, err
	}
	owner, name, ok := strings.Cut(ch.Subject, "/")
	if !ok || owner == "" || name == "" {
		return nil, nil, ErrChallenge
	}
	u, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrChallenge, Unanswered("subject", err))
	}
	if u == nil || u.IsForbidden || u.IsDeleted || u.Machine() {
		return nil, nil, ErrChallenge
	}
	// What this request writes stands on the proof the challenge was filed for.
	if ch.Proved > 0 {
		sessions.SetSince(c.Fiber(), ch.Proved)
	}
	return u, ch, nil
}

// enrollTokenFrom extracts a candidate KindEnroll id from explicit credentials
// first (Bearer, X-MFA-Challenge, JSON body "challenge"), falling back to the
// browser challenge cookie only when the request is not cross-site forgeable.
func enrollTokenFrom(c *zip.Ctx) string {
	if b := httpx.Bearer(c); b != "" && !strings.Contains(b, ".") {
		return b
	}
	if h := strings.TrimSpace(c.Header("X-MFA-Challenge")); h != "" {
		return h
	}
	if body := c.Body(); len(body) > 0 {
		var probe struct {
			Challenge string `json:"challenge"`
		}
		if json.Unmarshal(body, &probe) == nil && strings.TrimSpace(probe.Challenge) != "" {
			return strings.TrimSpace(probe.Challenge)
		}
	}
	if ck := c.Fiber().Cookies(challengeCookie); ck != "" {
		if !sessions.Forgeable(sessions.RequestOf(c.Fiber())) {
			return ck
		}
	}
	return ""
}

// passwordChangePayload is the server-pinned state carried by a
// KindPasswordChange challenge.
type passwordChangePayload struct {
	Source string           `json:"source"`          // "login" | "federation"
	Login  *loginForm       `json:"login,omitempty"` // sanitized authorize passthrough
	Fed    *fedResumeParams `json:"fed,omitempty"`   // original federated authorize params
	Done   bool             `json:"done,omitempty"`  // set true once PUT /v1/iam/password updates password
}

// MarkPasswordChangeComplete records on a live KindPasswordChange challenge
// that the user has set a fresh password during this ceremony.
func MarkPasswordChangeComplete(ctx context.Context, db orm.DB, id string) error {
	return UpdateChallengePayload(ctx, db, id, KindPasswordChange, nowFunc(), func(ch *schema.LoginChallenge) error {
		var p passwordChangePayload
		if ch.Payload != "" {
			_ = json.Unmarshal([]byte(ch.Payload), &p)
		}
		p.Done = true
		// The new password proves them again, past the void that goes with it.
		ch.Proved = time.Now().Unix() + 1
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		ch.Payload = string(raw)
		return nil
	})
}

// MarkEnrollComplete records on a live KindEnroll challenge that the user has
// enrolled and verified mfaType during this ceremony.
func MarkEnrollComplete(ctx context.Context, db orm.DB, id, mfaType string) error {
	return UpdateChallengePayload(ctx, db, id, KindEnroll, nowFunc(), func(ch *schema.LoginChallenge) error {
		var p enrollPayload
		if ch.Payload != "" {
			_ = json.Unmarshal([]byte(ch.Payload), &p)
		}
		p.Enrolled = true
		p.Held = append(p.Held, mfaType)
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		ch.Payload = string(raw)
		return nil
	})
}
