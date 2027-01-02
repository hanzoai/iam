// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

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

// PathLoginFactors is the held sign-in's own view of its second step: GET lists the
// factors that may answer it, POST sends a code over one of them. It serves both
// kinds of held sign-in (password/code and federated), because a person choosing
// between a text and an authenticator is doing one thing whichever door they used.
//
// Public, before the Guard: the challenge cookie is the whole authority, and it is
// authority over this one sign-in only.
const (
	PathLoginFactors = "/v1/iam/login/factors"
	PathMfaChallenge = "/v1/iam/mfa/challenge"
	PathMfaSend      = "/v1/iam/mfa/send"
)

const (
	// maxTries is how many answers one held sign-in accepts. A mistyped digit is a
	// retry, not a new sign-in; the sixth answer is neither.
	maxTries = 5
	// maxSends is how many codes one held sign-in sends, across every channel.
	maxSends = 5
	// maxMisses bounds wrong answers for one ACCOUNT across all its held sign-ins in
	// missWindow, so starting the sign-in over does not buy a fresh allowance.
	maxMisses  = 10
	missWindow = 15 * time.Minute
)

// CodeFactorRefused is the `code` beside a wrong answer the same held sign-in will
// take again. Every other refusal carries CodeLoginRequired: the sign-in is over.
const CodeFactorRefused = "factor_refused"

var (
	errTries = errors.New("too many incorrect codes; wait a few minutes and sign in again")
	errSends = errors.New("too many codes were sent for this sign-in; sign in again")
)

func routeLoginFactors(r *zip.Group, db orm.DB) {
	r.Raw(http.MethodGet, PathLoginFactors, loginFactorsHandler(db))
	r.Raw(http.MethodPost, PathLoginFactors, loginFactorSendHandler(db))
	r.Raw(http.MethodGet, PathMfaChallenge, mfaChallengeHandler(db))
	r.Raw(http.MethodPost, PathMfaSend, mfaSendHandler(db))
}

// heldFactor is one way to answer a held sign-in, as its page draws it.
type heldFactor struct {
	MfaType            string `json:"mfaType"`
	IsPreferred        bool   `json:"isPreferred"`
	MfaRememberInHours int    `json:"mfaRememberInHours"`
	// Sent reports that a code for this factor is out and can still be entered.
	Sent bool `json:"sent"`
	// Destination is the privacy-masked address/number (e.g. "z•••@hanzo.ai", "•••• 34").
	Destination string `json:"destination,omitempty"`
	// Hint names the destination without disclosing it: the last two digits of a
	// number, the first letter and domain of an address.
	Hint string `json:"hint,omitempty"`
	// RetryIn is how many seconds until another code may be asked for.
	RetryIn int `json:"retryIn,omitempty"`
}

// held resolves a live challenge of either held-sign-in kind WITHOUT spending it.
func held(ctx context.Context, db orm.DB, id string, now time.Time) (*schema.LoginChallenge, error) {
	if id == "" {
		return nil, ErrChallenge
	}
	ch, err := orm.Get[schema.LoginChallenge](db, challengeOwner+"/"+id)
	if err != nil || !live(ch, now) {
		return nil, ErrChallenge
	}
	return ch, nil
}

func live(ch *schema.LoginChallenge, now time.Time) bool {
	return ch != nil && !ch.Used && ch.Tries < maxTries && now.Unix() <= ch.ExpireIn &&
		(ch.Kind == KindMfa || ch.Kind == KindFederation)
}

// subject loads the account a challenge holds. The challenge row is the only source.
func subject(ctx context.Context, db orm.DB, ch *schema.LoginChallenge) (*schema.User, error) {
	owner, name, _ := strings.Cut(ch.Subject, "/")
	u, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil {
		return nil, err
	}
	if u == nil || u.IsForbidden || u.IsDeleted {
		return nil, ErrChallenge
	}
	return u, nil
}

// loginFactorsHandler lists the factors a held sign-in may be answered with, which
// of them has a code out, and a masked destination for each. A page that did not
// hold the sign-in itself — the one a browser lands on after signing in with another
// identity provider — has no other way to learn them.
func loginFactorsHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		c.SetHeader("Cache-Control", "no-store")
		ctx, now := c.Context(), nowFunc()
		ch, err := held(ctx, db, ReadChallenge(c, ""), now)
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeLoginRequired)
		}
		return answerFactors(c, db, ch, now)
	}
}

// forgedSend reports whether another page could have caused this request. The
// challenge cookie rides on any form a sibling host posts here, so a request resting
// on it alone must be this origin's own; one that names the challenge proves it
// holds it.
func forgedSend(c *zip.Ctx, named string) bool {
	return named == "" && sessions.Forgeable(sessions.RequestOf(c.Fiber()))
}

type factorSendForm struct {
	Challenge string `json:"challenge"`
	MfaType   string `json:"mfaType"`
}

// loginFactorSendHandler sends a one-time code over the factor the person picked.
// The request names a factor and never a destination: the address is the account's
// own, and only a factor this sign-in was held offering is served. A code asked for
// again too soon answers with the one already out.
func loginFactorSendHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		c.SetHeader("Cache-Control", "no-store")
		var f factorSendForm
		if err := c.Bind(&f); err != nil {
			return httpx.Err(c, "invalid request body")
		}
		if forgedSend(c, f.Challenge) {
			return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
		}
		ctx, now := c.Context(), nowFunc()
		id := ReadChallenge(c, f.Challenge)
		ch, err := held(ctx, db, id, now)
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeLoginRequired)
		}
		if !factor.Delivered(f.MfaType) || !offers(ch, f.MfaType) {
			return httpx.Err(c, "invalid multi-factor authentication type")
		}
		user, err := subject(ctx, db, ch)
		if err != nil {
			return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
		}
		dest := factor.Destination(user, f.MfaType)
		if dest == "" {
			return httpx.Err(c, "that code could not be sent")
		}
		if _, retry := otp.Outstanding(ctx, db, ch.Purpose, user.Owner, dest, now); retry > 0 {
			return answerFactors(c, db, ch, now)
		}
		if ch, err = countSend(ctx, db, id, now); err != nil {
			return httpx.Err(c, err.Error())
		}
		if err := otp.IssueFor(ctx, db, ch.Purpose, user.Owner, dest, c.Fiber().IP(), user, now); err != nil && !errors.Is(err, otp.ErrTooSoon) {
			return httpx.Err(c, "that code could not be sent")
		}
		SetChallenge(c, id)
		return answerFactors(c, db, ch, now)
	}
}

func answerFactors(c *zip.Ctx, db orm.DB, ch *schema.LoginChallenge, now time.Time) error {
	list, err := buildHeldFactors(c, db, ch, now, false)
	if err != nil {
		return err
	}
	return httpx.Ok(c, list)
}

func buildHeldFactors(c *zip.Ctx, db orm.DB, ch *schema.LoginChallenge, now time.Time, includeDestination bool) ([]heldFactor, error) {
	ctx := c.Context()
	user, err := subject(ctx, db, ch)
	if err != nil {
		return nil, httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
	}
	org, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err != nil {
		return nil, httpx.Err(c, err.Error())
	}
	hours := 0
	// A federated resume takes no "don't ask again", so it offers none.
	if org != nil && ch.Kind == KindMfa {
		hours = org.MfaRememberInHours
	}
	list := make([]heldFactor, 0, len(ch.Offered))
	for i, t := range ch.Offered {
		isPref := t == user.PreferredMfaType || (user.PreferredMfaType == "" && i == 0 && len(ch.Offered) == 1)
		h := heldFactor{MfaType: t, IsPreferred: isPref, MfaRememberInHours: hours}
		if factor.Delivered(t) {
			dest := factor.Destination(user, t)
			var retry time.Duration
			h.Sent, retry = otp.Outstanding(ctx, db, ch.Purpose, user.Owner, dest, now)
			h.RetryIn = int((retry + time.Second - 1) / time.Second)
			h.Hint = mask(t, dest)
			if includeDestination {
				h.Destination = h.Hint
			}
		}
		list = append(list, h)
	}
	return list, nil
}

// mfaChallengeHandler reads the second step a held sign-in is waiting on,
// from the challenge cookie the sign-in page holds: its kind, and the factors
// it may be answered with — preferred first, each saying whether a code is
// already out and showing a masked destination. It changes nothing.
func mfaChallengeHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		c.SetHeader("Cache-Control", "no-store")
		ctx, now := c.Context(), nowFunc()
		id := c.Fiber().Cookies(challengeCookie)
		ch, err := held(ctx, db, id, now)
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeLoginRequired)
		}
		list, err := buildHeldFactors(c, db, ch, now, true)
		if err != nil {
			return err
		}
		return httpx.Ok(c, map[string]any{
			"kind":    ch.Kind,
			"factors": list,
		})
	}
}

// mfaSendHandler sends a one-time code for one of the held sign-in's
// delivered factors (sms or email), to the destination on file and nowhere
// else. Asked again too soon, it refuses rather than send twice.
func mfaSendHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		c.SetHeader("Cache-Control", "no-store")
		var f factorSendForm
		if err := c.Bind(&f); err != nil {
			return httpx.Err(c, "invalid request body")
		}
		if forgedSend(c, f.Challenge) {
			return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
		}
		ctx, now := c.Context(), nowFunc()
		id := ReadChallenge(c, f.Challenge)
		ch, err := held(ctx, db, id, now)
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeLoginRequired)
		}
		if !factor.Delivered(f.MfaType) || !offers(ch, f.MfaType) {
			return httpx.Err(c, "invalid multi-factor authentication type")
		}
		user, err := subject(ctx, db, ch)
		if err != nil {
			return httpx.ErrCode(c, ErrChallenge.Error(), CodeLoginRequired)
		}
		dest := factor.Destination(user, f.MfaType)
		if dest == "" || !otp.DeliveryConfigured() {
			return httpx.Err(c, "that code could not be sent")
		}
		if _, retry := otp.Outstanding(ctx, db, ch.Purpose, user.Owner, dest, now); retry > 0 {
			return httpx.Err(c, otp.ErrTooSoon.Error())
		}
		if ch, err = countSend(ctx, db, id, now); err != nil {
			return httpx.Err(c, err.Error())
		}
		if err := otp.IssueFor(ctx, db, ch.Purpose, user.Owner, dest, c.Fiber().IP(), user, now); err != nil {
			if errors.Is(err, otp.ErrTooSoon) {
				return httpx.Err(c, err.Error())
			}
			return httpx.Err(c, "that code could not be sent")
		}
		SetChallenge(c, id)
		return httpx.Ok(c, map[string]any{
			"mfaType":     f.MfaType,
			"sent":        true,
			"destination": mask(f.MfaType, dest),
		})
	}
}

// mask names a destination to the person who owns it and to nobody else.
func mask(mfaType, dest string) string {
	if mfaType == factor.Email {
		local, domain, ok := strings.Cut(dest, "@")
		if !ok || local == "" {
			return ""
		}
		first := []rune(local)[0]
		return string(first) + "•••@" + domain
	}
	if len(dest) < 6 {
		return ""
	}
	return "•••• " + dest[len(dest)-2:]
}

// countSend charges one code to the held sign-in and renews its life, so a code sent
// near the end of it can still be entered. maxSends bounds the renewals.
func countSend(ctx context.Context, db orm.DB, id string, now time.Time) (*schema.LoginChallenge, error) {
	return updateHeld(ctx, db, id, now, func(ch *schema.LoginChallenge) error {
		if ch.Sends >= maxSends {
			return errSends
		}
		ch.Sends++
		ch.ExpireIn = now.Add(challengeTTL).Unix()
		return nil
	})
}

// misses counts the wrong answers given for an account inside missWindow. A sign-in
// that finished counts none: its tries ended in the right answer.
func misses(ctx context.Context, db orm.DB, subject string, now time.Time) (int, error) {
	rows, err := orm.TypedQuery[schema.LoginChallenge](db).
		Filter("Subject=", subject).
		Filter("TriedAt>=", now.Add(-missWindow).Unix()).
		GetAll(ctx)
	if err != nil && err != orm.ErrNotFound {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		if !r.Used {
			n += r.Tries
		}
	}
	return n, nil
}

func updateHeld(ctx context.Context, db orm.DB, id string, now time.Time, change func(*schema.LoginChallenge) error) (*schema.LoginChallenge, error) {
	var out *schema.LoginChallenge
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		ch, err := orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if err != nil || !live(ch, now) {
			return ErrChallenge
		}
		if err := change(ch); err != nil {
			return err
		}
		out = ch
		return ch.UpdateCtx(ctx)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// answerHeld checks one answer to a held sign-in and, when it is right, spends the
// challenge and returns it with its account. When it is wrong the refusal has been
// written: CodeFactorRefused while tries remain, CodeLoginRequired when none do.
//
// The whole decision is made under the ACCOUNT's lock: concurrent answers, over one
// held sign-in or many, are counted and judged one at a time.
func answerHeld(c *zip.Ctx, db orm.DB, id, kind, mfaType, passcode, recoveryCode string) (*schema.LoginChallenge, *schema.User, error) {
	ctx, now := c.Context(), nowFunc()
	end := func(err error) (*schema.LoginChallenge, *schema.User, error) {
		ClearChallenge(c)
		return nil, nil, httpx.ErrCode(c, err.Error(), CodeLoginRequired)
	}
	parked, err := held(ctx, db, id, now)
	if err != nil {
		return end(ErrChallenge)
	}
	if passcode == "" && recoveryCode == "" {
		return nil, nil, httpx.ErrCode(c, "missing passcode or recovery code", CodeFactorRefused)
	}
	known, err := subject(ctx, db, parked)
	if err != nil {
		return end(ErrChallenge)
	}
	// Comparing a recovery code is slow by design, so it is matched here and only
	// spent under the lock, where the code it matched must still be unspent.
	match := ""
	if passcode == "" {
		match = factor.MatchRecovery(known, recoveryCode)
	}
	var (
		ch      *schema.LoginChallenge
		user    *schema.User
		refused wrongAnswer
	)
	err = db.RunInTransaction(ctx, func(tx orm.DB) error {
		// A fault of the store's is returned as it came, so the transaction is tried
		// again; only a missing or finished row ends the sign-in.
		refused = ""
		var err error
		if user, err = store.LockUser(tx, known); err != nil {
			return err
		}
		if user.IsForbidden || user.IsDeleted {
			return ErrChallenge
		}
		ch, err = orm.GetForUpdate[schema.LoginChallenge](tx, challengeOwner+"/"+id)
		if err != nil {
			return err
		}
		if !live(ch, now) || ch.Kind != kind {
			return ErrChallenge
		}
		// A recovery code is too long to guess, so the account's count does not stop
		// one: whoever knows the password must not be able to close the way back in.
		if passcode != "" {
			n, err := misses(ctx, tx, ch.Subject, now)
			if err != nil {
				return err
			}
			if n >= maxMisses {
				return errTries
			}
		}
		ch.Tries++
		ch.TriedAt = now.Unix()
		err = proveFactor(ctx, tx, user, ch, mfaType, passcode, match)
		if err != nil && !errors.As(err, &refused) {
			return err
		}
		ch.Used = err == nil
		return ch.UpdateCtx(ctx)
	})
	if errors.Is(err, errTries) {
		return end(errTries)
	}
	if errors.Is(err, ErrChallenge) || errors.Is(err, orm.ErrNotFound) {
		return end(ErrChallenge)
	}
	if a := httpx.Unwritten(err); a != nil {
		return nil, nil, httpx.Write(c, a)
	}
	if err != nil {
		return nil, nil, httpx.ErrCode(c, "that could not be checked; try again", CodeFactorRefused)
	}
	if refused != "" {
		if ch.Tries >= maxTries {
			return end(errTries)
		}
		return nil, nil, httpx.ErrCode(c, refused.Error(), CodeFactorRefused)
	}
	// A proven factor is a sign-in: what is still in an earlier form is rewritten,
	// after the lock is released because hashing is slow.
	if _, err := users.Convert(ctx, db, user, "", ""); err != nil {
		slog.Error("iam: credentials were not converted", "user", user.Owner+"/"+user.Name, "err", err)
	}
	ClearChallenge(c)
	// What this finishes was proven when the sign-in was held.
	sessions.SetSince(c.Fiber(), ch.Proved)
	return ch, user, nil
}

// spentStep reports whether subject already finished a sign-in with this
// authenticator step or a later one.
func spentStep(ctx context.Context, db orm.DB, subject string, step int64) (bool, error) {
	n, err := orm.TypedQuery[schema.LoginChallenge](db).
		Filter("Subject=", subject).Filter("Step>=", step).Count(ctx)
	return n > 0, err
}
