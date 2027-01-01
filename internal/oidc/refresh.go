// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Refresh-token rotation with reuse detection. A refresh token is an opaque,
// single-use bearer (stored only as a SHA-256 hash): every exchange consumes the
// presented token and mints a successor in the same rotation family. Presenting
// an already-consumed refresh is a replay — the whole family is revoked so a
// stolen token cannot outlive its legitimate successor (RFC 9700 §4.14). This is
// the load-bearing hardening over v1, whose refresh path is rotate-and-delete
// with no family cascade.

// refreshTokenGrant handles grant_type=refresh_token.
func refreshTokenGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	presented := param(c, "refresh_token")
	if presented == "" {
		return tokenError(c, 400, "invalid_request", "refresh_token is required")
	}
	clientID, clientSecret := clientAuth(c)

	tok, err := store.GetTokenByRefreshHash(ctx, db, hashToken(presented))
	if err != nil {
		return tokenUnread(c, "refresh token", err)
	}
	if tok == nil {
		return tokenError(c, 400, "invalid_grant", "refresh token is invalid or revoked")
	}
	app, err := resolveTokenApp(ctx, db, tok)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	if app == nil {
		return tokenError(c, 400, "invalid_grant", "refresh token is invalid or revoked")
	}

	// Client authentication: the presented client must be the grant's client, and
	// a confidential client must present its secret (RFC 6749 §6).
	//
	// Confidential is a property of the GRANT, not only of the registration —
	// tok.PublicGrant, set at establishment by the SAME bounded relaxation
	// authorizationCodeGrant documents. One registration can serve both shapes: a
	// backend path that holds the secret, and a CLI or SPA surface that signs in
	// as a public PKCE client and holds none. Demanding the secret here would
	// contradict the exchange that just succeeded without it — the client cannot
	// acquire one an hour later — and the session would die at the access token's
	// expiry, for exactly the clients refresh_token exists for.
	//
	// It never widens: a grant that WAS client-authenticated still must
	// authenticate, and a presented secret is always verified.
	if clientID != "" && subtle.ConstantTimeCompare([]byte(clientID), []byte(app.ClientId)) != 1 {
		return tokenError(c, 400, "invalid_grant", "client mismatch")
	}
	// Reserved-org confidential clients never bypass client authentication.
	if app.ClientSecret != "" && (clientSecret != "" || !tok.PublicGrant || policy.IsReservedOrg(app.Organization)) && !app.Proves(clientSecret) {
		return tokenErrorClient(c, "client authentication failed")
	}

	// Reuse detection: a consumed token was already rotated. Revoke the whole
	// family and refuse — a replay means the token leaked.
	if tok.RefreshConsumed {
		return replayed(c, db, tok.RefreshFamily)
	}
	if spent(tok, now) {
		return tokenError(c, 400, "invalid_grant", "refresh token expired")
	}

	// Optional scope narrowing — never widening (RFC 6749 §6).
	scope := tok.Scope
	if req := param(c, "scope"); req != "" {
		if !scopeSubset(req, tok.Scope) {
			return tokenError(c, 400, "invalid_scope", "requested scope exceeds the grant")
		}
		scope = req
	}

	// Rotate atomically in ONE transaction: lock and re-read the presented row
	// (GetForUpdate), consume it, mint the successor (including any fail-closed
	// SuperAdmin audit row), and persist the successor. A failed audit or mint
	// rolls back without consuming the refresh token, and racing rotations on
	// the same token mint at most once while losers detect replay and revoke the
	// family.
	nameSeed, err := newOpaqueToken()
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	storageID := tok.Key().Encode()
	var resp tokenResponse
	entered := false
	err = db.RunInTransactionWith(ctx, nil, func(tx orm.DB) error {
		entered = true
		cur, err := orm.GetForUpdate[schema.Token](tx, storageID)
		if orm.IsNotFound(err) {
			return errReplay
		}
		if err != nil {
			return Unanswered("refresh token", err)
		}
		if cur.RefreshConsumed {
			return errReplay
		}
		if spent(cur, now) {
			return errRefreshExpired
		}
		// An account that signs in with a wallet and holds no proven address is granted
		// nothing, a refresh included: the rotation is refused before it consumes the
		// token, so confirming an address lifts it without a new sign-in.
		if err := RefuseUnconfirmed(ctx, tx, cur.User); err != nil {
			return err
		}
		if err := holdAccount(ctx, tx, cur.User, cur.Issued()); err != nil {
			return err
		}
		cur.RefreshConsumed = true
		if err := cur.UpdateCtx(ctx); err != nil {
			return err
		}
		nu := &schema.Token{
			Owner:        cur.Owner,
			Application:  cur.Application,
			Organization: cur.Organization,
			User:         cur.User,
			Scope:        scope,
			Nonce:        cur.Nonce,
			Resource:     cur.Resource,
			RedirectUri:  cur.RedirectUri,
			// Carry establishment properties forward across rotation.
			PublicGrant: cur.PublicGrant,
			Device:      cur.Device,
			EndsAt:      cur.EndsAt,
		}
		nu.Name = "rt-" + nameSeed[:24]
		r, err := issueTokens(ctx, tx, c, app, nu, cur.RefreshFamily, now)
		if err != nil {
			return err
		}
		if err := store.PersistToken(ctx, tx, nu); err != nil {
			return err
		}
		resp = r
		return nil
	})
	if errors.Is(err, errReplay) {
		return replayed(c, db, tok.RefreshFamily)
	}
	if errors.Is(err, errVoided) {
		return tokenError(c, 400, "invalid_grant", "refresh token is invalid or revoked")
	}
	if errors.Is(err, errRefreshExpired) {
		return tokenError(c, 400, "invalid_grant", "refresh token expired")
	}
	if err != nil {
		if !entered {
			return tokenUnread(c, "refresh token", err)
		}
		return mintError(c, err)
	}
	store.Reap(c.Context(), db, "tokens", now)
	return c.JSON(200, resp)
}

// spent reports whether a grant can no longer be renewed: its refresh token
// expired, or the end the sign-in asked for has come.
func spent(t *schema.Token, now time.Time) bool {
	return t.RefreshExpireIn != 0 && now.Unix() > t.RefreshExpireIn ||
		t.EndsAt != 0 && now.Unix() >= t.EndsAt
}

// errReplay is a rotation that found its presented token already consumed or revoked.
var errReplay = errors.New("oidc: refresh token already rotated")

// errRefreshExpired is a refresh token that expired before the rotation locked it.
var errRefreshExpired = errors.New("oidc: refresh token expired")

// replayed answers a refresh token presented a second time: its family is
// removed, and only then is the replay reported. A family that could not be
// removed is answered 503, so the client keeps the token it has; that token stays
// consumed, so the next presentation finds the replay again and removes it then.
func replayed(c *zip.Ctx, db orm.DB, family string) error {
	if err := revokeRefreshFamily(c.Context(), db, family); err != nil {
		slog.Error("iam: a replayed refresh token's family was not revoked", "family", family, "err", err)
		return tokenUnavailable(c)
	}
	return tokenError(c, 400, "invalid_grant", "refresh token replay detected")
}

// revokeRefreshFamily deletes every token row in a rotation family, all or none
// — the containment response when a rotated refresh token is replayed.
func revokeRefreshFamily(ctx context.Context, db orm.DB, family string) error {
	if family == "" {
		return nil
	}
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		return store.Each(ctx, tx, func(q orm.DB) orm.Query {
			return q.Query("tokens").Filter("RefreshFamily=", family)
		}, func(tx orm.DB, page []store.Row[schema.Token]) error {
			for _, row := range page {
				if err := tx.Delete(ctx, row.Key); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// scopeSubset reports whether every scope in sub is present in super.
func scopeSubset(sub, super string) bool {
	for _, s := range strings.Fields(sub) {
		if !hasScope(super, s) {
			return false
		}
	}
	return true
}
