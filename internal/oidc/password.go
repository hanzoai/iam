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

	"hanzo.ai/iam/internal/cred"
	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/seal"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// PUT /v1/iam/password — the ONE place a person's own password is written.
//
// It closes a hole with no bottom: nothing anywhere consumed a verification code
// and set a credential, so /v1/iam/verification-codes minted and delivered a code
// that no endpoint could redeem into a password. A locked-out person could not
// finish a reset by any route, and a signed-in person could not rotate their own
// password either — every writer (users update, admin upsert, SCIM) is
// admin-scoped, because internal/authz deliberately gates the self clause to GET
// so a regular user cannot carry isAdmin on a full-row write. Widening that
// clause is the privilege escalation the comment there guards against, so the
// self path belongs here instead: one endpoint, self-scoped, with the ONE field
// it may write.
//
// Two proofs of the same person, one write site:
//
//   - A SIGNED-IN caller proves it with the password being replaced. The subject
//     is ALWAYS the caller (callerOf), exactly as PUT /v1/iam/consent does it —
//     the body never names a target on this arm, so there is no shape in which
//     this writes somebody else's credential.
//   - A LOCKED-OUT caller has no session, which is the whole point, so it names
//     the account and proves it with a code delivered to that account's own
//     address. The code is spent by [otp.Consume], which is bound to the account
//     it was minted for.
//
// It is not a second authentication scheme and must never become one. Nothing
// here mints a session, a token or an authorization code: a person who lands a
// reset then signs in through /v1/iam/login like anybody else, second factor
// included. The old-password proof runs through users.Authenticate — the single
// human-credential check — so the account lockout applies to a rotation exactly
// as it applies to a login.
const PathPassword = "/v1/iam/password"

// errPasswordCode is the ONE refusal for every way the code arm can fail:
// unknown account, wrong or expired or spent or foreign code, nothing able to
// deliver. They collapse to one answer because telling them apart answers "does
// this address have an account" to anyone who asks.
const errPasswordCode = "the code is incorrect or has expired"

// passwordBody is the wire shape. Exactly one proof may be present, and which
// one it is selects the arm.
type passwordBody struct {
	// The account being recovered, for a caller who cannot be signed in. Read on
	// the CODE arm only — a signed-in caller is resolved from its own session or
	// token, never from these.
	Organization string `json:"organization"`
	Username     string `json:"username" url:"-"` // email, username OR phone
	// The three fields that decide the write, each `url:"-"` so the BODY is the
	// only place it can be stated. A scalar without that tag binds from the query
	// on every method and binds AFTER the body, so it does not merely offer a
	// second source — it overrides the first. A URL is also the part of a request
	// that gets written down: access and proxy logs, browser history, the Referer
	// of whatever the answer links to. A credential belongs in none of those.

	// Code is the one-time code delivered to the account's own address.
	Code string `json:"code" url:"-"`
	// OldPassword is the credential being replaced, the proof a signed-in caller
	// gives instead of a code.
	OldPassword string `json:"oldPassword" url:"-"`
	// Password is the new credential. It must satisfy the platform floor and the
	// organization's own complexity options.
	Password string `json:"password" url:"-"`
	// Challenge is a short-lived KindPasswordChange challenge issued when an
	// account flagged needUpdatePassword=true signs in and must set a fresh
	// password before receiving a full session or token.
	Challenge string `json:"challenge" url:"-"`

	// The two credentials a signed-in caller can present, bound from the request
	// headers so this stays a typed op. `json:"-"` keeps them off the body and out
	// of the query string, so the header is the only way to present either.
	//
	// Both, because the two arms of this endpoint serve two callers: the portal
	// holds a session cookie, an API client holds a bearer. Resolving only one of
	// them would silently take password change away from the other. Site, Origin,
	// Host and Type are what the cookie is judged by (sessions.Forgeable).
	Cookie       string `json:"-" header:"Cookie"`
	Auth         string `json:"-" header:"Authorization"`
	MfaChallenge string `json:"-" header:"X-MFA-Challenge"`
	Site         string `json:"-" header:"Sec-Fetch-Site"`
	Origin       string `json:"-" header:"Origin"`
	Host         string `json:"-" header:"Host"`
	Type         string `json:"-" header:"Content-Type"`
}

func challengeCookieFrom(header string) string {
	for _, c := range readCookies(header) {
		if c.Name == challengeCookie {
			return c.Value
		}
	}
	return ""
}

func passwordChallengeID(in *passwordBody) string {
	if c := strings.TrimSpace(in.Challenge); c != "" {
		return c
	}
	if b := httpx.BearerValue(in.Auth); b != "" && !strings.Contains(b, ".") {
		return b
	}
	if h := strings.TrimSpace(in.MfaChallenge); h != "" {
		return h
	}
	if ck := challengeCookieFrom(in.Cookie); ck != "" {
		if !sessions.Forgeable(sessions.Request{Method: http.MethodPut, Site: in.Site, Origin: in.Origin, Host: in.Host, Type: in.Type}) {
			return ck
		}
	}
	return ""
}

// asker is what this PUT presents to say who is asking.
func (in *passwordBody) asker() asker {
	return asker{Method: http.MethodPut, Cookie: sessionCookie(in.Cookie), Site: in.Site, Origin: in.Origin, Host: in.Host, Type: in.Type, Bearer: httpx.BearerValue(in.Auth)}
}

// sessionCookie is the session value carried by a raw `Cookie` header, or "".
// A typed op is handed the header rather than the request, so the parse that
// fiber's c.Cookies does lives here instead.
func sessionCookie(header string) string {
	for _, c := range readCookies(header) {
		if c.Name == sessions.CookieName {
			return c.Value
		}
	}
	return ""
}

// readCookies parses a Cookie header with the standard library's own rules, so a
// quoted value or an unusual separator is read exactly as net/http reads it.
func readCookies(header string) []*http.Cookie {
	if header == "" {
		return nil
	}
	return (&http.Request{Header: http.Header{"Cookie": []string{header}}}).Cookies()
}

// putPasswordHandler replaces the calling person's password. Only their own —
// there is no shape of this request that writes somebody else's.
//
// Prove who you are with the password you are replacing, or — when you cannot
// sign in at all — with a code sent to the address the account already holds.
// Exactly one of the two: a request carrying both proves nothing more than
// either, and answering it would mean deciding which one mattered.
//
// A reset also clears the account lockout, in the SAME transaction as the
// digest. Replacing a credential retires the run of guesses against the old one,
// and without this a person who reset a forgotten password was still refused for
// up to fifteen more minutes — with the brand-new password they had just chosen.
func putPasswordHandler(db orm.DB) zip.TypedHandler[passwordBody, httpx.Answer] {
	return func(ctx context.Context, in *passwordBody) (*httpx.Answer, error) {
		in.Code = strings.TrimSpace(in.Code)
		in.Username = strings.TrimSpace(in.Username)
		if in.Password == "" {
			return httpx.Bad(400, "password cannot be empty", ""), nil
		}
		if in.Code != "" && in.OldPassword != "" {
			return httpx.Bad(400, "send either the current password or a verification code, not both", ""), nil
		}

		var user *schema.User
		var pwChallengeID string
		// The session that stays: this browser's, when the person is signed in and
		// gives the password they are replacing. A reset keeps none.
		var keep string
		// When the person was proven: what was voided at or after it writes no
		// password. A code is its own proof and states nothing.
		var since int64
		began := time.Now().Unix()
		switch {
		case in.Code != "":
			var err error
			if user, err = verifyCodeSubject(ctx, db, *in); err != nil {
				return unstored("account", err), nil
			}
			if user == nil {
				return httpx.Bad(400, errPasswordCode, ""), nil
			}
		case in.OldPassword != "":
			owner, name, err := callerFrom(ctx, db, in.asker())
			if err != nil {
				return callerAnswer(err), nil
			}
			since = began
			if user, err = store.GetUserByName(ctx, db, owner, name); err != nil {
				return unstored("account", err), nil
			}
			if user == nil {
				return httpx.Bad(400, "the user does not exist", ""), nil
			}
			held, err := sessions.AccountsValue(ctx, sessionCookie(in.Cookie), db)
			if err != nil {
				return unstored("session", err), nil
			}
			for _, sc := range held {
				if sc.Owner == owner && sc.Name == name {
					keep = sc.SID
				}
			}
			// The one human-credential check, so a rotation is subject to the same
			// lockout as a login and a correct old password clears the running count.
			scheme, err := loginOrgPasswordType(ctx, db, user.Owner)
			if err != nil {
				return answerUnread("organization", err), nil
			}
			ok, locked, err := users.Authenticate(ctx, db, user, in.OldPassword, scheme, nowFunc())
			if err != nil {
				return answerUnread("account", err), nil
			}
			if locked {
				return httpx.Bad(400, "too many failed attempts; the account is temporarily locked", ""), nil
			}
			if !ok {
				return httpx.Bad(400, "the current password is incorrect", ""), nil
			}
		default:
			cid := passwordChallengeID(in)
			if cid == "" {
				return httpx.Bad(400, "send either the current password or a verification code, not both", ""), nil
			}
			ch, err := PeekChallenge(ctx, db, cid, KindPasswordChange, nowFunc())
			if err != nil {
				return httpx.Bad(400, ErrChallenge.Error(), ""), nil
			}
			owner, name, ok := strings.Cut(ch.Subject, "/")
			if !ok || owner == "" || name == "" {
				return httpx.Bad(400, ErrChallenge.Error(), ""), nil
			}
			user, err = store.GetUserByName(ctx, db, owner, name)
			if err != nil || user == nil || user.IsForbidden || user.IsDeleted || user.Machine() {
				return httpx.Bad(400, ErrChallenge.Error(), ""), nil
			}
			pwChallengeID, since = ch.Name, ch.Proved
		}

		// Complexity is the org's, floored by the platform's — the same rule signup
		// enforces, from the same function, so a password that could not have been
		// registered cannot be arrived at by resetting either.
		org, err := store.GetOrganizationByName(ctx, db, user.Owner)
		if err != nil {
			return unstored("organization", err), nil
		}
		var options []string
		if org != nil {
			options = org.PasswordOptions
		}
		if msg := passwordPolicyError(options, in.Password); msg != "" {
			return httpx.Bad(400, msg, ""), nil
		}
		hash, err := cred.Hash(in.Password)
		if err != nil {
			return httpx.Bad(400, "server_error", ""), nil
		}
		// One row-locked write for the digest AND the lockout, through the same seam
		// every other pre-authentication user-row write uses. Clearing the counter
		// here rather than in users.Update is deliberate: a full-row admin profile
		// edit must keep carrying it forward (F-6), because an omitted counter there
		// would silently unlock a locked account mid-attack. What retires the run of
		// guesses is replacing the credential they were aimed at, which is this.
		//
		// The code is spent, and the parked sign-in marked, in the same transaction, so
		// a write that fails leaves both to be used again.
		//
		// A code sent to the account's own address and spent here proves that address,
		// and this write replaces the only password anybody holds — so whoever set the
		// old one can no longer sign in with it, and the proof is recorded with the
		// credential it belongs to.
		reason := "password changed"
		if in.Code != "" {
			reason = "password reset"
		}
		act := users.Act(ctx, user.Owner, reason)
		act.Actor = user.Owner + "/" + user.Name
		// The new password and the end of what was signed in with the old one are
		// one transaction: neither happens without the other.
		change := func(tx orm.DB) error {
			if _, err := updateUser(ctx, tx, user.Owner, user.Name, func(tx orm.DB, u *schema.User) error {
				if since > 0 && u.Voids(since) {
					return errVoided
				}
				if in.Code != "" {
					ok, err := setsPassword(ctx, tx, user, in, otp.ConsumeFor)
					if err != nil {
						return err
					}
					if !ok {
						return errCodeGone
					}
				}
				sealed, err := seal.Seal(hash, u.Anchor(), seal.Password)
				if err != nil {
					return err
				}
				u.PasswordHash = sealed
				u.PasswordType = cred.TypeArgon2id
				u.PasswordSalt = ""
				u.SigninWrongTimes = 0
				u.LastSigninWrongTime = ""
				u.NeedUpdatePassword = false
				now := provisionNow()
				u.LastChangePasswordTime = now
				if in.Code != "" && u.Email != "" && store.NormalizeEmail(in.Username) == store.NormalizeEmail(u.Email) {
					u.EmailVerified = true
				}
				u.UpdatedTime = now
				return nil
			}); err != nil {
				return err
			}
			if err := store.Void(ctx, tx, user.Owner, user.Name, keep, act); err != nil {
				return err
			}
			if pwChallengeID != "" {
				return MarkPasswordChangeComplete(ctx, tx, pwChallengeID)
			}
			return nil
		}
		if err := db.RunInTransaction(ctx, change); errors.Is(err, errCodeGone) {
			return httpx.Bad(400, errPasswordCode, ""), nil
		} else if errors.Is(err, errVoided) {
			return httpx.Bad(400, "the account ended its sign-ins; sign in again", ""), nil
		} else if errors.Is(err, ErrChallenge) {
			return httpx.Bad(400, ErrChallenge.Error(), ""), nil
		} else if err != nil {
			return unstored("account", err), nil
		}
		store.PastVoid()
		if pwChallengeID != "" {
			return httpx.Good(map[string]any{"challenge": pwChallengeID, "passwordUpdated": true}), nil
		}
		return httpx.Good(nil), nil
	}
}

// errCodeGone is a code spent by another request between its check and this one.
var errCodeGone = errors.New("password: the code was already spent")

// unstored answers a password change the store failed, at read or write. What the
// store said goes to the log.
func unstored(what string, err error) *httpx.Answer {
	if a := httpx.Unwritten(err); a != nil {
		return a
	}
	if IsUnanswered(Unanswered(what, err)) {
		return Unavailable()
	}
	slog.Error("iam: the password was not changed", "at", what, "err", err)
	return httpx.Bad(http.StatusInternalServerError, "server_error", "")
}

// verifyCodeSubject resolves the account a code-proved reset is for and checks
// the code WITHOUT retiring it yet, so a password policy refusal does not burn
// a valid code. Every refusal collapses to nil so the response never reveals
// whether an account exists.
//
// Delivery must be configured, for the same reason codeLogin requires it: a
// process that cannot send a code cannot have sent the one it is being asked to
// trust.
func verifyCodeSubject(ctx context.Context, db orm.DB, in passwordBody) (*schema.User, error) {
	if !otp.DeliveryConfigured() || in.Organization == "" || in.Username == "" {
		return nil, nil
	}
	// The SAME non-roster resolution login uses for non-shared apps: name first,
	// then email, then phone, then accounts registered in the org the caller names.
	// Password resets deliberately stay off the shared-app membership roster
	// (TestLogin_PasswordGrantAndResetStayOffTheRoster).
	user, err := resolveLoginUser(ctx, db, in.Organization, in.Username, false)
	if err != nil {
		if errors.Is(err, store.ErrEmailAmbiguous) || errors.Is(err, store.ErrPhoneAmbiguous) || errors.Is(err, store.ErrMemberAmbiguous) {
			return nil, nil
		}
		return nil, err
	}
	ok, err := setsPassword(ctx, db, user, &in, otp.VerifyFor)
	if err != nil || !ok {
		return nil, err
	}
	return user, nil
}

// setsPassword asks check, which looks at the codes of one purpose (otp.VerifyFor,
// otp.ConsumeFor), whether the code in presents may set user's password: one that was
// asked for to do that, or a general one, which signs its reader in anywhere as it is.
// One asked for through an application that is not the platform's signs in there and
// may not (CodePurpose).
func setsPassword(ctx context.Context, db orm.DB, user *schema.User, in *passwordBody,
	check func(context.Context, orm.DB, string, *schema.User, string, string, time.Time) (bool, error)) (bool, error) {
	for _, purpose := range []string{otp.PurposeReset, otp.PurposeCode} {
		if ok, err := check(ctx, db, purpose, user, in.Username, in.Code, nowFunc()); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}
