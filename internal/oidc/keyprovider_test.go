// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"lux.network/crypto/pq/mldsa/mldsa65"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/testhttp"
)

// kmsOpaqueSigner implements crypto.Signer without exposing any raw private key
// type, proving IAM signs purely through crypto.Signer.
type kmsOpaqueSigner struct {
	pub  crypto.PublicKey
	sign func(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error)
}

func (k kmsOpaqueSigner) Public() crypto.PublicKey { return k.pub }
func (k kmsOpaqueSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(r, msg, opts)
}

type testKeyProvider struct {
	defaultKid string
	signers    map[string]*keyring.SigningKey
	pubs       []keyring.PublicKey
	err        error
}

func (p *testKeyProvider) ActiveSigner(_ context.Context, kid string) (*keyring.SigningKey, error) {
	if p.err != nil {
		return nil, p.err
	}
	if kid == "" {
		kid = p.defaultKid
	}
	if sk, ok := p.signers[kid]; ok {
		return sk, nil
	}
	return nil, keyring.ErrNoKey
}

func (p *testKeyProvider) PublicKeys(_ context.Context) ([]keyring.PublicKey, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.pubs, nil
}

// With an injected KMS KeyProvider, JWT signing, JWT verification, and JWKS
// serving work end-to-end with db == nil (ZERO SQL) and empty $IAM_SIGNING_KEYS.
func TestKeyProvider_NilDB_SignVerifyAndJWKS_MLDSA65(t *testing.T) {
	t.Setenv(keyring.EnvDir, "")

	sk1, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub2, sk2, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	opaque1 := kmsOpaqueSigner{
		pub: sk1.PublicKey(),
		sign: func(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
			if opts != nil && opts.HashFunc() != crypto.Hash(0) {
				return nil, errors.New("ML-DSA-65 must not pre-hash")
			}
			return sk1.SignDeterministic(msg, nil)
		},
	}
	opaque2 := kmsOpaqueSigner{
		pub: pub2,
		sign: func(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
			if opts != nil && opts.HashFunc() != crypto.Hash(0) {
				return nil, errors.New("ML-DSA-65 must not pre-hash")
			}
			return mldsa65.Sign(sk2, msg, nil, false)
		},
	}

	kp := &testKeyProvider{
		defaultKid: "cert-hanzo-mldsa65",
		signers: map[string]*keyring.SigningKey{
			"cert-hanzo-mldsa65": {Kid: "cert-hanzo-mldsa65", Alg: "MLDSA65", Signer: opaque1},
			"cert-zoo-mldsa65":   {Kid: "cert-zoo-mldsa65", Signer: opaque2},
		},
		pubs: []keyring.PublicKey{
			{Kid: "cert-zoo-mldsa65", Key: pub2},
			{Kid: "cert-hanzo-mldsa65", Alg: "MLDSA65", Key: sk1.PublicKey()},
		},
	}
	keyring.UseKeyProvider(kp)
	t.Cleanup(func() { keyring.UseKeyProvider(nil) })

	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	// 1. Mint access + ID tokens with db == nil using default active key and named kid.
	app := testApp()
	app.Owner = "admin"
	app.Cert = "" // default active key from KMS
	s1, err := signerFor(ctx, nil, app, "https://hanzo.id", origin{})
	if err != nil {
		t.Fatalf("signerFor default key (nil db): %v", err)
	}
	if s1.Kid() != "cert-hanzo-mldsa65" || s1.Alg() != algMLDSA65 {
		t.Fatalf("signer1 = (%q, %q), want (cert-hanzo-mldsa65, MLDSA65)", s1.Kid(), s1.Alg())
	}

	accessTok, err := s1.Sign(app, Identity{Id: "hanzo/alice", Name: "alice", Email: "alice@hanzo.ai"}, "openid profile", "", time.Hour, now)
	if err != nil {
		t.Fatalf("Sign with opaque KMS signer: %v", err)
	}
	idTok, err := s1.SignID(app, Identity{Id: "hanzo/alice", Name: "alice"}, "openid", "nonce-kms", time.Hour, now)
	if err != nil {
		t.Fatalf("SignID with opaque KMS signer: %v", err)
	}

	// Verify both tokens with db == nil through IAM's own verification path.
	claims, err := parseToken(ctx, nil, accessTok)
	if err != nil {
		t.Fatalf("parseToken access (nil db): %v", err)
	}
	if claims.Subject != "hanzo/alice" || claims.Issuer != "https://hanzo.id" {
		t.Fatalf("unexpected access claims: %+v", claims)
	}
	idClaims, err := parseToken(ctx, nil, idTok)
	if err != nil {
		t.Fatalf("parseToken id (nil db): %v", err)
	}
	if idClaims.Nonce != "nonce-kms" || idClaims.TokenType != "id-token" {
		t.Fatalf("unexpected id claims: %+v", idClaims)
	}

	// Named kid (CIRCL mldsa65 opaque signer) with db == nil.
	app2 := testApp()
	app2.Owner = "admin"
	app2.Cert = "cert-zoo-mldsa65"
	s2, err := signerFor(ctx, nil, app2, "https://zoo.id", origin{})
	if err != nil {
		t.Fatalf("signerFor named kid (nil db): %v", err)
	}
	tok2, err := s2.Sign(app2, Identity{Id: "zoo/bob", Name: "bob"}, "openid", "", time.Hour, now)
	if err != nil {
		t.Fatalf("Sign with circl opaque signer: %v", err)
	}
	if _, err := parseToken(ctx, nil, tok2); err != nil {
		t.Fatalf("parseToken circl token (nil db): %v", err)
	}

	// 2. Serve JWKS over HTTP with db == nil on all 4 canonical paths.
	zapp := zip.New(zip.Config{AppName: "iam-kms-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(zapp.Group(""), nil)

	var etag string
	var jwk1 map[string]any
	for _, path := range []string{PathJWKS, PathJWKSJSONV1, PathJWKSRoot, PathJWKSJSON} {
		resp, body := do(t, zapp, formReqNoBody("GET", path))
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s (nil db) status = %d, want 200 (%s)", path, resp.StatusCode, string(body))
		}
		if resp.Header.Get("ETag") == "" {
			t.Fatalf("GET %s missing ETag", path)
		}
		etag = resp.Header.Get("ETag")
		jwk1 = jwkByKid(t, body, "cert-hanzo-mldsa65")
		if jwk1["kty"] != "MLDSA" || jwk1["alg"] != "MLDSA65" || jwk1["use"] != "sig" {
			t.Fatalf("%s: unexpected jwk1 = %v", path, jwk1)
		}
		jwk2 := jwkByKid(t, body, "cert-zoo-mldsa65")
		if jwk2["kty"] != "MLDSA" || jwk2["alg"] != "MLDSA65" || jwk2["use"] != "sig" {
			t.Fatalf("%s: unexpected jwk2 = %v", path, jwk2)
		}
	}

	// Conditional GET returns 304.
	condReq := formReqNoBody("GET", PathJWKS)
	condReq.Header.Set("If-None-Match", etag)
	condResp, _ := do(t, zapp, condReq)
	if condResp.StatusCode != 304 {
		t.Fatalf("conditional GET status = %d, want 304", condResp.StatusCode)
	}

	// 3. Independently verify the minted JWT using the raw `x` served by JWKS.
	rawPub, err := base64.RawURLEncoding.DecodeString(jwk1["x"].(string))
	if err != nil {
		t.Fatalf("decode jwk x: %v", err)
	}
	pubFromJWKS, err := mldsa.NewPublicKey(mldsa.MLDSA65(), rawPub)
	if err != nil {
		t.Fatalf("parse mldsa pub from JWKS: %v", err)
	}
	var verified Claims
	if _, err := jwt.ParseWithClaims(accessTok, &verified, func(*jwt.Token) (any, error) {
		return pubFromJWKS, nil
	}, jwt.WithValidMethods([]string{algMLDSA65}), jwt.WithTimeFunc(func() time.Time { return now.Add(time.Minute) })); err != nil {
		t.Fatalf("verify JWT against JWKS public key: %v", err)
	}
	if verified.Subject != "hanzo/alice" {
		t.Fatalf("verified subject = %q, want hanzo/alice", verified.Subject)
	}
}

// Legacy RSA opaque crypto.Signer is refused under Pure-PQ default and works
// only when CryptoPolicy.AllowLegacyClassicalCrypto is explicitly enabled.
func TestKeyProvider_LegacyRSAOpaqueSignerRespectsCryptoPolicy(t *testing.T) {
	t.Setenv(keyring.EnvDir, "")
	rk := sharedKey(t)
	opaqueRSA := kmsOpaqueSigner{
		pub: &rk.PublicKey,
		sign: func(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
			return rsa.SignPKCS1v15(r, rk, opts.HashFunc(), digest)
		},
	}

	kp := &testKeyProvider{
		defaultKid: "cert-rsa-kms",
		signers: map[string]*keyring.SigningKey{
			"cert-rsa-kms": {Kid: "cert-rsa-kms", Alg: "RS256", Signer: opaqueRSA},
		},
		pubs: []keyring.PublicKey{
			{Kid: "cert-rsa-kms", Alg: "RS256", Key: &rk.PublicKey},
		},
	}
	keyring.UseKeyProvider(kp)
	t.Cleanup(func() { keyring.UseKeyProvider(nil) })

	ctx := context.Background()
	prev := CurrentCryptoPolicy()
	SetCryptoPolicy(CryptoPolicy{})
	t.Cleanup(func() { SetCryptoPolicy(prev) })

	// Default Pure-PQ policy refuses classical RSA signing and omits it from JWKS.
	if _, err := NewSignerFromKey(kp.signers["cert-rsa-kms"], nil, "https://hanzo.id"); !errors.Is(err, ErrLegacyClassicalDisabled) {
		t.Fatalf("Pure-PQ default RSA signer err = %v, want ErrLegacyClassicalDisabled", err)
	}
	body, _, err := publish(ctx, nil)
	if err != nil {
		t.Fatalf("publish (Pure-PQ): %v", err)
	}
	if hasKid(t, body, "cert-rsa-kms") {
		t.Fatal("Pure-PQ JWKS published a legacy RSA key")
	}

	// Explicit legacy opt-in enables opaque RSA signing, JWKS, and verification.
	allowLegacyClassicalForTest(t)
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	s, err := signerFor(ctx, nil, testApp(), "https://hanzo.id", origin{})
	if err != nil {
		t.Fatalf("signerFor RSA opaque signer: %v", err)
	}
	if s.Alg() != "RS256" || s.PublicKey() == nil || s.PublicKey().N.Cmp(rk.N) != 0 {
		t.Fatalf("unexpected RSA signer metadata: alg=%q pub=%v", s.Alg(), s.PublicKey())
	}
	tok, err := s.Sign(testApp(), Identity{Id: "hanzo/legacy"}, "openid", "", time.Hour, now)
	if err != nil {
		t.Fatalf("Sign RSA opaque: %v", err)
	}
	if _, err := parseToken(ctx, nil, tok); err != nil {
		t.Fatalf("parseToken RSA opaque (nil db): %v", err)
	}
	body, _, err = publish(ctx, nil)
	if err != nil {
		t.Fatalf("publish (legacy opt-in): %v", err)
	}
	jwk := jwkByKid(t, body, "cert-rsa-kms")
	if jwk["kty"] != "RSA" || jwk["alg"] != "RS256" {
		t.Fatalf("unexpected RSA jwk: %v", jwk)
	}
}

// Clearing the KeyProvider immediately invalidates cached JWKS and restores
// standalone SQL-backed behavior.
func TestKeyProvider_ClearRestoresStandaloneFallback(t *testing.T) {
	app, db := newServer(t)
	seedMLDSACert(t, db, "cert-sql-standalone")

	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	keyring.UseKeyProvider(&testKeyProvider{
		defaultKid: "cert-kms-only",
		signers:    map[string]*keyring.SigningKey{"cert-kms-only": {Kid: "cert-kms-only", Signer: sk}},
		pubs:       []keyring.PublicKey{{Kid: "cert-kms-only", Key: sk.PublicKey()}},
	})
	t.Cleanup(func() { keyring.UseKeyProvider(nil) })

	// With KeyProvider installed, JWKS serves KMS keys.
	resp, body := do(t, app, formReqNoBody("GET", PathJWKS))
	if resp.StatusCode != 200 || !hasKid(t, body, "cert-kms-only") || hasKid(t, body, "cert-sql-standalone") {
		t.Fatalf("with KeyProvider: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Clearing KeyProvider immediately invalidates keySet and falls back to SQL.
	keyring.UseKeyProvider(nil)
	resp2, body2 := do(t, app, formReqNoBody("GET", PathJWKS))
	if resp2.StatusCode != 200 || !hasKid(t, body2, "cert-sql-standalone") || hasKid(t, body2, "cert-kms-only") {
		t.Fatalf("after clearing KeyProvider: status=%d body=%s", resp2.StatusCode, string(body2))
	}
}
