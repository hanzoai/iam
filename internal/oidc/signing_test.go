// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"crypto/mldsa"

	"github.com/golang-jwt/jwt/v5"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/testkey"
	"hanzo.ai/iam/pkg/schema"
)

// NewSignerFromCert signs ML-DSA-65 and nothing else: the signer's alg is the
// registered JOSE name, so a token can never be signed under another.
func TestNewSignerFromCert_SignsMLDSA65(t *testing.T) {
	s, err := NewSignerFromCert(mldsaCert(t, "cert-pq"), "https://hanzo.id")
	if err != nil {
		t.Fatalf("build signer: %v", err)
	}
	if s.Alg() != "ML-DSA-65" {
		t.Fatalf("alg = %q, want ML-DSA-65", s.Alg())
	}
}

// The post-quantum path is real: an ML-DSA-65 token signed by the Signer
// verifies through the full package verify path (resolve kid → cert → public
// key → stdlib mldsa Verify).
func TestSigner_MLDSA65RoundTripThroughVerify(t *testing.T) {
	db := openTestDB(t)
	cert := mldsaCert(t, "cert-pq")
	persistCert(t, db, cert)

	s, err := NewSignerFromCert(cert, "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
	if s.Alg() != algMLDSA65 {
		t.Fatalf("alg = %q, want ML-DSA-65", s.Alg())
	}
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	tok, err := s.SignID(testApp(), Identity{Id: "hanzo/alice", Email: "alice@hanzo.ai", Name: "alice", Display: "Alice"}, "openid", "nonce-xyz", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifyToken(context.Background(), db, tok)
	if err != nil {
		t.Fatalf("verify ML-DSA-65 token: %v", err)
	}
	if claims.Subject != "hanzo/alice" || claims.Nonce != "nonce-xyz" || claims.TokenType != "id-token" {
		t.Fatalf("claims wrong: %+v", claims)
	}
}

// SignID echoes the nonce and marks the token as an id-token (OIDC Core).
func TestSignID_EchoesNonce(t *testing.T) {
	key := testKey(t)
	s := NewMLDSASigner(key, "cert-hanzo", "https://hanzo.id")
	now := time.Unix(1_800_000_000, 0)
	tok, err := s.SignID(testApp(), Identity{Id: "hanzo/alice", Email: "a@h.ai", Name: "alice", Display: "Alice"}, "openid", "n-123", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	var claims Claims
	if _, err := jwt.ParseWithClaims(tok, &claims, func(*jwt.Token) (any, error) { return key.PublicKey(), nil },
		jwt.WithValidMethods([]string{algMLDSA65}), jwt.WithTimeFunc(func() time.Time { return now.Add(time.Minute) })); err != nil {
		t.Fatal(err)
	}
	if claims.Nonce != "n-123" {
		t.Fatalf("nonce = %q, want n-123", claims.Nonce)
	}
	if claims.TokenType != "id-token" {
		t.Fatalf("tokenType = %q, want id-token", claims.TokenType)
	}
}

// verifyToken refuses alg:none — a forged unsigned token can never select a
// trusting verification path.
func TestVerifyToken_RejectsAlgNone(t *testing.T) {
	db := openTestDB(t)
	persistCert(t, db, mldsaCert(t, "cert-hanzo"))

	header := b64url(t, `{"alg":"none","typ":"JWT","kid":"cert-hanzo"}`)
	payload := b64url(t, `{"sub":"hanzo/attacker","iss":"https://hanzo.id"}`)
	forged := header + "." + payload + "."
	if _, err := verifyToken(context.Background(), db, forged); err == nil {
		t.Fatal("alg:none token accepted")
	}
}

// verifyToken fails closed on a kid that resolves to no signing cert.
func TestVerifyToken_RejectsUnknownKid(t *testing.T) {
	db := openTestDB(t)
	persistCert(t, db, mldsaCert(t, "cert-hanzo"))
	other := mldsaCert(t, "cert-ghost") // never persisted
	s, _ := NewSignerFromCert(other, "https://hanzo.id")
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))
	tok, _ := s.Sign(testApp(), Identity{Id: "hanzo/alice"}, "openid", "", time.Hour, now)
	if _, err := verifyToken(context.Background(), db, tok); err == nil {
		t.Fatal("token with an unknown kid was accepted")
	}
}

// A tenant cannot shadow a platform signing key: a cert created under a
// non-platform owner with a colliding name (kid) never verifies a forged token,
// even when a real platform cert of the same name also exists.
func TestVerify_TenantCannotShadowSigningKey(t *testing.T) {
	db := openTestDB(t)
	base := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, base.Add(time.Minute))

	// Legit platform signing cert (admin owner, shared key), kid = cert-hanzo.
	persistCert(t, db, mldsaCert(t, "cert-hanzo"))

	// Attacker creates a cert with the SAME name under their own org + their key.
	attackerKey := testkey.New(t)
	ac := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, PrivateKey: testkey.Private(attackerKey)}
	ac.Owner, ac.Name = "attacker-org", "cert-hanzo"
	persistCert(t, db, ac)

	// Attacker forges a token signed with THEIR key, kid=cert-hanzo, claiming admin.
	forger := NewMLDSASigner(attackerKey, "cert-hanzo", "https://hanzo.id")
	forged, err := forger.Sign(&schema.Application{ClientId: "victim"}, Identity{Id: "admin/superadmin"}, "openid", "", time.Hour, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyToken(context.Background(), db, forged); err == nil {
		t.Fatal("FORGERY ACCEPTED: a tenant cert shadowed a platform signing key")
	}
}

// A cert under a non-platform owner is never a trusted signing key, even when it
// is the only cert with that name.
func TestVerify_NonPlatformCertNeverTrusted(t *testing.T) {
	db := openTestDB(t)
	base := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, base.Add(time.Minute))

	attackerKey := testkey.New(t)
	ac := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, PrivateKey: testkey.Private(attackerKey)}
	ac.Owner, ac.Name = "attacker-org", "cert-evil"
	persistCert(t, db, ac)

	forger := NewMLDSASigner(attackerKey, "cert-evil", "https://hanzo.id")
	forged, _ := forger.Sign(&schema.Application{ClientId: "victim"}, Identity{Id: "admin/superadmin"}, "openid", "", time.Hour, base)
	if _, err := verifyToken(context.Background(), db, forged); err == nil {
		t.Fatal("a non-platform cert must never verify a token")
	}
}

// --- cert builders + helpers ---

func mldsaCert(t *testing.T, name string) *schema.Cert {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	c := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, PrivateKey: testkey.Private(sk)}
	c.Owner, c.Name = "admin", name
	return c
}

// persistCert stores a cert's identity and stages its key the way a deployment
// supplies one: the row keeps no key material, so a read-back gets the same key
// only because the ring holds it.
//
// The key is staged only for a cert a deployment would actually mount one for —
// a reserved signing owner. That is not test bookkeeping, it is the case under
// test: material is addressed by name because the name is the `kid`, so staging
// a tenant cert's key would hand the attacker's key to the platform cert of the
// same name, which is precisely the shadowing these tests refuse.
func persistCert(t *testing.T, db orm.DB, cert *schema.Cert) {
	t.Helper()
	if policy.IsSigningOwner(cert.Owner) {
		keyring.Set(cert.Name, cert.PrivateKey)
	}
	c := orm.New[schema.Cert](db)
	model := c.Model
	*c = *cert
	c.Model = model
	c.SetId(cert.Owner + "/" + cert.Name)
	if err := c.CreateCtx(context.Background()); err != nil {
		t.Fatalf("persist cert: %v", err)
	}
}

func b64url(t *testing.T, s string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// nowFuncSet pins the package clock for the duration of a test.
func nowFuncSet(t *testing.T, at time.Time) {
	t.Helper()
	prev := nowFunc
	nowFunc = func() time.Time { return at }
	t.Cleanup(func() { nowFunc = prev })
}
