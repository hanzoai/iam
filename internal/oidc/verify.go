// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Pre-built JWT parsers for the common zero-extra-options path (avoiding
// per-call Parser + option slice allocations while still delegating clock
// reads to nowFunc so tests overriding nowFunc stay exact).
var (
	pqTokenParser     = jwt.NewParser(jwt.WithValidMethods(pqAcceptedAlgs), jwt.WithTimeFunc(func() time.Time { return nowFunc() }))
	legacyTokenParser = jwt.NewParser(jwt.WithValidMethods(legacyAcceptedAlgs), jwt.WithTimeFunc(func() time.Time { return nowFunc() }))
)

// Token verification is a pure reduction of a signed value: read the `kid`,
// resolve the matching signing Cert, check the signature under an explicit
// algorithm allowlist (Pure-PQ MLDSA65 by default; classical RSA/ECDSA only
// when CryptoPolicy.AllowLegacyClassicalCrypto is explicitly enabled; never
// alg:none, never HMAC), and validate the standard time claims. Every
// protected route reduces a bearer the same way, so a token is trusted for
// exactly what it cryptographically is — no more.

// VerifyToken is the exported bearer-verification primitive the authz layer
// reuses to gate the CRUD surface: it is verifyBearer, so a bearer presented to a
// protected route is held to the same signature, algorithm, key and time checks
// as every OIDC route, and is an access token this IAM issued. Uses the active
// process CryptoPolicy (Pure-PQ MLDSA65 by default).
func VerifyToken(ctx context.Context, db orm.DB, tokenStr string) (*Claims, error) {
	claims, _, _, err := verifyBearerUserWithPolicy(ctx, db, tokenStr, CurrentCryptoPolicy())
	return claims, err
}

// VerifyTokenUser verifies a bearer access token like VerifyToken and also
// returns the user row already loaded for the revocation/voids check when
// loaded is true (non-Program tokens), so authz.resolve avoids a redundant
// second GetUserBySubject database round-trip on every authenticated request.
func VerifyTokenUser(ctx context.Context, db orm.DB, tokenStr string) (claims *Claims, user *schema.User, loaded bool, err error) {
	return verifyBearerUserWithPolicy(ctx, db, tokenStr, CurrentCryptoPolicy())
}

// VerifyTokenWithPolicy verifies a bearer access token under an explicit
// CryptoPolicy without mutating process-wide state. The zero CryptoPolicy
// enforces native post-quantum MLDSA65 only.
func VerifyTokenWithPolicy(ctx context.Context, db orm.DB, tokenStr string, p CryptoPolicy) (*Claims, error) {
	claims, _, _, err := verifyBearerUserWithPolicy(ctx, db, tokenStr, p)
	return claims, err
}

// errNotBearer refuses a signed token that is not an access token: an id_token
// proves a sign-in to the client it was issued to and carries no authority to
// act, and a token naming no audience or an issuer this IAM does not serve was
// not minted as a credential here.
var errNotBearer = errors.New("verify: not an access token")

// errConfined refuses a confined token (schema.Confined) as a bearer. It was
// delegated for model calls, and nothing IAM serves is one: read as the person
// it names it would be their whole account, keys and sign-in methods included,
// and IAM resolves authority from the row, so it would be their SuperAdmin too.
var errConfined = errors.New("verify: a confined token is not a bearer here")

// verifyBearer is the verification of a credential presented to act: verifyToken,
// then the token must be an access token (tokenType "access-token"), name an
// audience, carry an issuer this IAM mints under or accepts (IAM_ACCEPTED_ISSUERS), and not be confined. It is the
// PLATFORM's: a token an organization's own cert signed resolves no kid here and
// carries no platform issuer, so every route that grants authority refuses it.
func verifyBearer(ctx context.Context, db orm.DB, tokenStr string) (*Claims, error) {
	return verifyBearerWithPolicy(ctx, db, tokenStr, CurrentCryptoPolicy())
}

func verifyBearerWithPolicy(ctx context.Context, db orm.DB, tokenStr string, p CryptoPolicy) (*Claims, error) {
	claims, _, _, err := verifyBearerUserWithPolicy(ctx, db, tokenStr, p)
	return claims, err
}

func verifyBearerUserWithPolicy(ctx context.Context, db orm.DB, tokenStr string, p CryptoPolicy) (*Claims, *schema.User, bool, error) {
	claims, err := parseTokenWithPolicy(ctx, db, tokenStr, p)
	if err != nil {
		return nil, nil, false, err
	}
	// A runner's token (hanzo_runner) is the Factory's. It names the Factory as its
	// audience, which this check does not compare, so the marker is what keeps it from
	// being a bearer here.
	if claims.TokenType != "access-token" || len(claims.Audience) == 0 || !accepts(claims.Issuer) || claims.Runner != nil {
		return nil, nil, false, errNotBearer
	}
	if schema.Confined(claims.Scope) {
		return nil, nil, false, errConfined
	}
	// A token its subject's account voided (schema.User.Voids) speaks for authority
	// that account no longer holds: it was demoted or removed after the token was
	// minted, and the signature alone would carry the old claims to their expiry.
	// Client-credentials tokens belong to applications, not user records; missing,
	// forbidden, and deleted subjects keep their existing authz/handler refusal
	// semantics rather than turning 403/machine-bearer checks into 401 here.
	if claims.Type != schema.Program {
		u, err := store.GetUserBySubject(ctx, db, claims.Subject)
		if err != nil {
			return nil, nil, false, Unanswered("subject", err)
		}
		var iat int64
		if claims.IssuedAt != nil {
			iat = claims.IssuedAt.Unix()
		}
		if u.Voids(iat) {
			return nil, nil, false, errVoided
		}
		return claims, u, true, nil
	}
	return claims, nil, false, nil
}

// errVoided refuses a token minted before its account's epoch (store.Void).
var errVoided = store.ErrVoided

// verifyToken parses tokenStr, verifies its signature against the Cert named by
// the token's kid, and returns the validated claims. It fails closed on an
// unknown kid, a disallowed algorithm, a bad signature, or an expired token.
func verifyToken(ctx context.Context, db orm.DB, tokenStr string) (*Claims, error) {
	return parseToken(ctx, db, tokenStr)
}

// verifyHint verifies an id_token_hint: the SAME signature check, the SAME
// closed algorithm allowlist and the SAME trusted-kid resolution as any bearer,
// with the expiry deliberately not enforced. A hint an organization's own cert
// signed (tenant.go) is held to that organization's keys and issuer alone.
//
// A hint is not a credential and grants nothing — it only NARROWS what the
// caller may receive, by naming the person the client believes is signed in. And
// it is expired by construction: a relying party sends its LAST id_token to ask
// "is this same person still signed in?", which is a question one asks precisely
// when the token has run out (OIDC Core §3.1.2.1 asks authorization servers to
// accept it anyway). Refusing the expired hint would not be strict, it would be
// backwards: the hint would be dropped, the check it exists to perform would not
// run, and the client would silently receive a grant for whoever else happened
// to be signed in on that browser.
//
// The signature is still mandatory, so nobody can invent a hint.
func verifyHint(ctx context.Context, db orm.DB, tokenStr string) (*Claims, error) {
	return parseIssued(ctx, db, tokenStr, jwt.WithoutClaimsValidation())
}

// parseToken is the one verification path: trusted-kid key resolution, a closed
// algorithm allowlist (Pure-PQ MLDSA65 by default), and the caller's choice of
// claim validation. The only thing any caller may vary is `extra` — never the
// key lookup, never the allowlist.
func parseToken(ctx context.Context, db orm.DB, tokenStr string, extra ...jwt.ParserOption) (*Claims, error) {
	return parseTokenWithPolicy(ctx, db, tokenStr, CurrentCryptoPolicy(), extra...)
}

func parseTokenWithPolicy(ctx context.Context, db orm.DB, tokenStr string, p CryptoPolicy, extra ...jwt.ParserOption) (*Claims, error) {
	claims := &Claims{}
	keyFunc := func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("verify: token has no kid")
		}
		// Resolve from the installed platform KeyProvider first (zero SQL;
		// works even when db is nil).
		if kp := keyring.Provider(); kp != nil {
			pubs, err := kp.PublicKeys(ctx)
			if err != nil {
				return nil, Unanswered("signing key", err)
			}
			for _, pk := range pubs {
				if pk.Kid != kid || pk.Key == nil {
					continue
				}
				if pk.Alg != "" && schema.NormalizeCryptoAlgorithm(pk.Alg) != schema.NormalizeCryptoAlgorithm(t.Method.Alg()) {
					return nil, errors.New("verify: signing algorithm mismatch")
				}
				return pk.Key, nil
			}
			if db == nil {
				return nil, errors.New("verify: unknown signing key")
			}
		}
		if db == nil {
			return nil, errors.New("verify: unknown signing key")
		}
		// Resolve the kid ONLY among trusted platform signing certs, so a token
		// signed by a tenant-created cert with a colliding name never verifies.
		cert, err := store.GetSigningCert(ctx, db, kid)
		if err != nil {
			return nil, Unanswered("signing key", err)
		}
		if cert == nil {
			return nil, errors.New("verify: unknown signing key")
		}
		// The delegation key signs confined tokens and nothing else; anything else
		// under its kid was not minted by delegate.go.
		if cert.Delegates() && !schema.Confined(claims.Scope) {
			return nil, errors.New("verify: the delegation key signs confined tokens only")
		}
		pub, _, _, err := certPublicKey(cert)
		if err != nil {
			return nil, err
		}
		return pub, nil
	}
	if len(extra) == 0 {
		parser := pqTokenParser
		if p.AllowLegacyClassicalCrypto {
			parser = legacyTokenParser
		}
		if _, err := parser.ParseWithClaims(tokenStr, claims, keyFunc); err != nil {
			return nil, err
		}
		return claims, nil
	}
	opts := append([]jwt.ParserOption{
		jwt.WithValidMethods(acceptedAlgsFor(p)),
		jwt.WithTimeFunc(nowFunc),
	}, extra...)
	if _, err := jwt.ParseWithClaims(tokenStr, claims, keyFunc, opts...); err != nil {
		return nil, err
	}
	return claims, nil
}

// refuseVoided is errVoided for a token row whose account voided it since it was
// issued (store.Voided).
func refuseVoided(ctx context.Context, db orm.DB, row *schema.Token) error {
	voided, err := store.Voided(ctx, db, row)
	if err != nil {
		return Unanswered("account", err)
	}
	if voided {
		return errVoided
	}
	return nil
}

// holdAccount is store.Hold, with a read the store did not answer said as such.
func holdAccount(ctx context.Context, tx orm.DB, subject string, since int64) error {
	err := store.Hold(ctx, tx, subject, since)
	if errors.Is(err, errVoided) {
		return err
	}
	return Unanswered("account", err)
}

// grantRow records row, a grant for a person proven at since, unless their account
// voided it in the meantime.
func grantRow(ctx context.Context, db orm.DB, row *schema.Token, since int64) error {
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		if err := holdAccount(ctx, tx, row.User, since); err != nil {
			return err
		}
		return store.PersistToken(ctx, tx, row)
	})
	if err == nil {
		store.Reap(ctx, db, "tokens", nowFunc())
	}
	return err
}
