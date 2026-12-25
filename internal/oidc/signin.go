// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The code→session exchange: POST /v1/iam/signin. After the authorize/login flow
// redirects back with `?code&state`, the console posts them here (code+state ride
// the query — what the @hanzo/iam client sends — or a JSON body) and iam redeems
// the code for a durable SESSION, returning the account envelope like get-account.
//
// This is the session-establishment counterpart to the OAuth token endpoint: the
// token endpoint trades a code (with client auth + PKCE) for an access token; signin
// trades it for the portal's signed hanzo_session cookie. Possession of the 256-bit
// single-use code is the proof — no client secret crosses this call — so the code is
// BURNED on use: a replay establishes no second session.

// PathSignin is the canonical code→session endpoint.
const PathSignin = "/v1/iam/signin"

// signinForm is the JSON body a non-query caller may post; the canonical @hanzo/iam
// client sends code+state on the query string.
type signinForm struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

// signinHandler completes a sign-in: it exchanges the one-time code your
// application was handed at the end of the login flow for a live session, and
// returns the signed-in account.
//
// The code works once. This is the call that turns a finished login into
// something your application can act on.
func signinHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()

		// Query first (the redirect-flow client posts code+state as query params),
		// then a JSON body for programmatic callers.
		code := c.Query("code")
		if code == "" {
			var f signinForm
			_ = c.Bind(&f)
			code = f.Code
		}
		if code == "" {
			return httpx.Err(c, "code is required")
		}

		tok, err := store.GetTokenByCode(ctx, db, code)
		if err != nil {
			return httpx.Write(c, answerUnread("authorization code", err))
		}
		now := nowFunc()
		// One opaque answer for unknown / already-redeemed / expired — no oracle, and
		// the same replay+expiry guards RedeemCode enforces (minus client/PKCE, which
		// this session exchange does not present).
		if tok == nil || tok.CodeIsUsed || (tok.CodeExpireIn != 0 && now.Unix() > tok.CodeExpireIn) {
			return httpx.Err(c, "the authorization code is invalid or expired")
		}
		// An impersonation code becomes a short token at its site and nothing
		// else: a session here would outlive it, carry no mark, and make the
		// operator's browser the person's at the issuer. It is not spent, so the
		// site that started it can still redeem it.
		if tok.Actor != "" {
			return httpx.Err(c, "an impersonation does not open a session here")
		}
		owner, name := splitSub(tok.User)
		if owner == "" || name == "" {
			return httpx.Err(c, "the authorization code has no subject")
		}

		// The code is burned and the session opened in one transaction on the
		// locked row: of two requests with one code, one signs in, and a code
		// whose session was not written is still good. The session is the code's
		// sign-in (sessions.SetSince), so a code voided since opens none.
		sessions.SetSince(c.Fiber(), tok.Issued())
		err = db.RunInTransaction(ctx, func(tx orm.DB) error {
			fresh, err := orm.GetForUpdate[schema.Token](tx, tok.Key().Encode())
			if orm.IsNotFound(err) {
				return ErrCodeUsed
			}
			if err != nil {
				return Unanswered("authorization code", err)
			}
			if fresh.CodeIsUsed {
				return ErrCodeUsed
			}
			if err := holdAccount(ctx, tx, fresh.User, fresh.Issued()); err != nil {
				return err
			}
			fresh.CodeIsUsed = true
			if err := fresh.UpdateCtx(ctx); err != nil {
				return err
			}
			// The session is registered for revocation as it is made (sessions.Set).
			return sessions.Set(ctx, c.Fiber(), tx, owner, name, fresh.Application)
		})
		switch {
		case errors.Is(err, ErrCodeUsed) || errors.Is(err, errVoided):
			return httpx.Err(c, "the authorization code is invalid or expired")
		case IsUnanswered(err):
			return httpx.Write(c, Unavailable())
		case err != nil:
			if a := httpx.Unwritten(err); a != nil {
				return httpx.Write(c, a)
			}
			return httpx.Err(c, "server_error")
		}

		env, status := accountEnvelopeFor(ctx, db, owner, name)
		return c.JSON(status, env)
	}
}
