// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"cmp"
	"context"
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
// token endpoint trades a code for an access token; signin trades it for the portal's
// signed hanzo_session cookie, and asks the same proof of it (codeProof).
//
// A session at the issuer is the person, everywhere, and a code is handed to the
// application it was issued to. So the code has to be one of the platform's own
// applications' (schema.Application.Platform, the rule PlatformBearer holds a bearer
// to). An organization's application is given its users' codes to sign them in to
// itself; it chose the PKCE challenge, so its proof says only that it is that
// application, and never that it may be its users.
//
// The code is spent whether or not it opens a session: one shown here by somebody it
// does not open one for is in the wrong place or the wrong hands. The two that are not:
// an impersonation's, whose site has yet to redeem it, and one the store did not answer
// about.

// PathSignin is the canonical code→session endpoint.
const PathSignin = "/v1/iam/signin"

// signinForm is the JSON body a non-query caller may post; the canonical @hanzo/iam
// client sends code+state on the query string.
type signinForm struct {
	Code         string `json:"code"`
	State        string `json:"state"`
	ClientId     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectUri  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
}

// signinHandler completes a sign-in: it exchanges the one-time code your
// application was handed at the end of the login flow for a live session, and
// returns the signed-in account.
//
// The code works once, and only for one of the platform's own applications. Send what
// the token endpoint takes with it: client_id, redirect_uri, and code_verifier or
// client_secret. Any other application exchanges its code at the token endpoint.
func signinHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()

		// Query first (the redirect-flow client posts code+state as query params),
		// then a JSON body for programmatic callers.
		code := c.Query("code")
		clientID, secret := clientAuth(c)
		proof := codeProof{client: clientID, secret: secret, redirect: param(c, "redirect_uri"), verifier: param(c, "code_verifier")}
		if code == "" {
			var f signinForm
			_ = c.Bind(&f)
			code = f.Code
			proof = codeProof{client: cmp.Or(clientID, f.ClientId), secret: cmp.Or(secret, f.ClientSecret),
				redirect: cmp.Or(proof.redirect, f.RedirectUri), verifier: cmp.Or(proof.verifier, f.CodeVerifier)}
		}
		if code == "" {
			return httpx.Err(c, "code is required")
		}

		tok, err := store.GetTokenByCode(ctx, db, code)
		if err != nil {
			return httpx.Write(c, answerUnread("authorization code", err))
		}
		now := nowFunc()
		// One opaque answer for unknown / already-redeemed / expired / not a code at all
		// (a device authorization waits on a person) — no oracle.
		if tok == nil || asksPerson(tok) || tok.CodeIsUsed || (tok.CodeExpireIn != 0 && now.Unix() > tok.CodeExpireIn) {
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

		app, err := resolveTokenApp(ctx, db, tok)
		if err != nil {
			return httpx.Write(c, answerUnread("application", err))
		}
		refusal := ""
		if app == nil || !app.Platform {
			refusal = "only the platform's own applications open a session here; exchange the code at the token endpoint"
		} else if _, err := proof.of(app, tok, now); err != nil {
			refusal = "the authorization code is invalid or expired"
		}
		if refusal != "" {
			if err := spend(ctx, db, tok); err != nil {
				return httpx.Write(c, answerUnread("authorization code", err))
			}
			return httpx.Err(c, refusal)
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

// spend uses up a code that was refused, so that it opens nothing anywhere.
func spend(ctx context.Context, db orm.DB, tok *schema.Token) error {
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		fresh, err := orm.GetForUpdate[schema.Token](tx, tok.Key().Encode())
		if orm.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return Unanswered("authorization code", err)
		}
		fresh.CodeIsUsed = true
		return fresh.UpdateCtx(ctx)
	})
}
