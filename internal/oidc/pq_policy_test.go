// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
	"lux.network/crypto/pq/mldsa/mldsa65"

	"hanzo.ai/iam/pkg/schema"
)

// Pure post-quantum ML-DSA-65 (FIPS 204) is the strict default for BOTH
// signing and verification. Legacy classical algorithms (RS256, RS512, ES256,
// ES384, ES512) are rejected unless explicitly opted into via typed Go fields:
// schema.Cert.LegacyInterop (cert creation/signing) and
// CryptoPolicy.AllowLegacyClassicalCrypto (token verification / rotation).

func TestCryptoPolicy_DefaultIsPurePQ(t *testing.T) {
	if p := CurrentCryptoPolicy(); p.AllowLegacyClassicalCrypto {
		t.Fatal("default CryptoPolicy must have AllowLegacyClassicalCrypto=false")
	}
	algs := acceptedAlgs()
	if len(algs) != 1 || algs[0] != algMLDSA65 {
		t.Fatalf("default acceptedAlgs() = %v, want [%s]", algs, algMLDSA65)
	}
}

func TestNewSignerFromCert_GatesClassicalWithoutOptIn(t *testing.T) {
	// Classical RSA cert without LegacyInterop: refused.
	rsaNoOpt := &schema.Cert{
		Owner:           "admin",
		Name:            "cert-rsa-unopted",
		CryptoAlgorithm: "RS256",
		PrivateKey:      rsaKeyToPEM(t, sharedKey(t)),
	}
	if _, err := NewSignerFromCert(rsaNoOpt, testApp(), "https://hanzo.id"); !errors.Is(err, ErrLegacyClassicalDisabled) {
		t.Fatalf("NewSignerFromCert(RSA, LegacyInterop=false) err = %v, want ErrLegacyClassicalDisabled", err)
	}
	if _, err := NewRSASignerFromCert(rsaNoOpt, "https://hanzo.id"); !errors.Is(err, ErrLegacyClassicalDisabled) {
		t.Fatalf("NewRSASignerFromCert(RSA, LegacyInterop=false) err = %v, want ErrLegacyClassicalDisabled", err)
	}

	// Classical EC cert without LegacyInterop: refused.
	ecNoOpt := ecCert(t, "cert-ec-unopted")
	ecNoOpt.LegacyInterop = false
	if _, err := NewSignerFromCert(ecNoOpt, testApp(), "https://hanzo.id"); !errors.Is(err, ErrLegacyClassicalDisabled) {
		t.Fatalf("NewSignerFromCert(EC, LegacyInterop=false) err = %v, want ErrLegacyClassicalDisabled", err)
	}

	// With explicit LegacyInterop=true: allowed.
	rsaOpt := *rsaNoOpt
	rsaOpt.LegacyInterop = true
	s, err := NewSignerFromCert(&rsaOpt, testApp(), "https://hanzo.id")
	if err != nil {
		t.Fatalf("NewSignerFromCert(RSA, LegacyInterop=true): %v", err)
	}
	if s.Alg() != "RS256" {
		t.Fatalf("alg = %q, want RS256", s.Alg())
	}

	// Post-quantum MLDSA65: always allowed without any opt-in flag.
	pq := mldsaCert(t, "cert-pq-default")
	pqSigner, err := NewSignerFromCert(pq, testApp(), "https://hanzo.id")
	if err != nil {
		t.Fatalf("NewSignerFromCert(MLDSA65): %v", err)
	}
	if pqSigner.Alg() != algMLDSA65 {
		t.Fatalf("alg = %q, want %s", pqSigner.Alg(), algMLDSA65)
	}
}

func TestVerifyToken_PurePQRejectsClassicalAndLegacyOptInAcceptsExistingRS256(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	// Persist an already-existing legacy RS256 cert row (simulating a pre-migration
	// live DB row with LegacyInterop=false) and a post-quantum MLDSA65 cert.
	legacyCert := &schema.Cert{
		Owner:           "admin",
		Name:            "cert-legacy-live",
		CryptoAlgorithm: "RS256",
		PrivateKey:      rsaKeyToPEM(t, sharedKey(t)),
	}
	persistCert(t, db, legacyCert)

	pqCert := mldsaCert(t, "cert-pq-live")
	persistCert(t, db, pqCert)

	// Mint one pre-existing RS256 access token and one MLDSA65 access token.
	rsSigner := NewRSASigner(sharedKey(t), "cert-legacy-live", "https://hanzo.id")
	rsTok, err := rsSigner.Sign(testApp(), Identity{Id: "hanzo/alice", Name: "alice"}, "openid", "", time.Hour, now)
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}

	pqSigner, err := NewSignerFromCert(pqCert, testApp(), "https://hanzo.id")
	if err != nil {
		t.Fatalf("build MLDSA65 signer: %v", err)
	}
	pqTok, err := pqSigner.Sign(testApp(), Identity{Id: "hanzo/alice", Name: "alice"}, "openid", "", time.Hour, now)
	if err != nil {
		t.Fatalf("sign MLDSA65: %v", err)
	}

	// Default Pure-PQ verification: MLDSA65 passes, RS256 is rejected fail-closed.
	if claims, err := VerifyToken(ctx, db, pqTok); err != nil || claims.Subject != "hanzo/alice" {
		t.Fatalf("Pure-PQ VerifyToken(MLDSA65) = (%+v, %v), want valid hanzo/alice", claims, err)
	}
	if _, err := VerifyToken(ctx, db, rsTok); err == nil {
		t.Fatal("Pure-PQ VerifyToken accepted legacy RS256 token without explicit opt-in")
	}

	// Per-call explicit opt-in: existing RS256 token verifies cleanly without mutating global state.
	claims, err := VerifyTokenWithPolicy(ctx, db, rsTok, CryptoPolicy{AllowLegacyClassicalCrypto: true})
	if err != nil || claims.Subject != "hanzo/alice" {
		t.Fatalf("VerifyTokenWithPolicy(legacy=true, RS256) = (%+v, %v), want valid hanzo/alice", claims, err)
	}
	// Global default remains Pure-PQ after VerifyTokenWithPolicy.
	if _, err := VerifyToken(ctx, db, rsTok); err == nil {
		t.Fatal("VerifyTokenWithPolicy mutated process default policy")
	}

	// Process-level rotation opt-in: both RS256 and MLDSA65 verify cleanly, and
	// existing RS256 cert can also sign and publish during rotation.
	allowLegacyClassicalForTest(t)
	if claims, err := VerifyToken(ctx, db, rsTok); err != nil || claims.Subject != "hanzo/alice" {
		t.Fatalf("rotation opt-in VerifyToken(RS256) = (%+v, %v), want valid hanzo/alice", claims, err)
	}
	if claims, err := VerifyToken(ctx, db, pqTok); err != nil || claims.Subject != "hanzo/alice" {
		t.Fatalf("rotation opt-in VerifyToken(MLDSA65) = (%+v, %v), want valid hanzo/alice", claims, err)
	}
	if !Publishes(legacyCert) {
		t.Fatal("rotation opt-in must publish existing RS256 cert in JWKS")
	}
}

func TestMLDSA65_SignJWKSPublishVerifyRoundTrip(t *testing.T) {
	app, db := newServer(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	_, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &schema.Cert{
		Owner:           "admin",
		Name:            "cert-pq-roundtrip",
		CryptoAlgorithm: schema.AlgMLDSA65,
		PrivateKey:      base64.StdEncoding.EncodeToString(sk.Bytes()),
	}
	persistCert(t, db, cert)

	// 1. Sign token with MLDSA65.
	signer, err := NewSignerFromCert(cert, testApp(), "https://hanzo.id")
	if err != nil {
		t.Fatalf("NewSignerFromCert: %v", err)
	}
	tok, err := signer.Sign(testApp(), Identity{Id: "hanzo/bob", Name: "bob"}, "openid", "", time.Hour, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// 2. Publish via JWKS endpoint and reconstruct ML-DSA-65 public key from JWK.
	resp, body := do(t, app, formReqNoBody("GET", PathJWKS))
	if resp.StatusCode != 200 {
		t.Fatalf("JWKS status = %d", resp.StatusCode)
	}
	jwk := jwkByKid(t, body, "cert-pq-roundtrip")
	if jwk["kty"] != "MLDSA" || jwk["alg"] != algMLDSA65 || jwk["use"] != "sig" {
		t.Fatalf("unexpected MLDSA65 JWK: %v", jwk)
	}
	rawPub, err := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	if err != nil {
		t.Fatalf("decode JWK x: %v", err)
	}
	pub := new(mldsa65.PublicKey)
	if err := pub.UnmarshalBinary(rawPub); err != nil {
		t.Fatalf("unmarshal MLDSA65 public key: %v", err)
	}

	// 3. Verify offline using the published JWK public key AND via IAM VerifyToken.
	var jwkClaims Claims
	if _, err := jwt.ParseWithClaims(tok, &jwkClaims, func(*jwt.Token) (any, error) {
		return pub, nil
	}, jwt.WithValidMethods([]string{algMLDSA65}), jwt.WithTimeFunc(nowFunc)); err != nil {
		t.Fatalf("offline JWK verify failed: %v", err)
	}
	if jwkClaims.Subject != "hanzo/bob" {
		t.Fatalf("offline verify subject = %q, want hanzo/bob", jwkClaims.Subject)
	}

	iamClaims, err := VerifyToken(ctx, db, tok)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if iamClaims.Subject != "hanzo/bob" {
		t.Fatalf("VerifyToken subject = %q, want hanzo/bob", iamClaims.Subject)
	}
}

func TestDiscovery_WidensOnlyWithExplicitLegacyOptIn(t *testing.T) {
	app, _ := newServer(t)

	// Default Pure-PQ: only MLDSA65.
	_, body := do(t, app, formReqNoBody("GET", PathDiscovery))
	d := decode(t, body)
	algs, _ := d["id_token_signing_alg_values_supported"].([]any)
	if len(algs) != 1 || algs[0] != algMLDSA65 {
		t.Fatalf("default discovery algs = %v, want [%s]", algs, algMLDSA65)
	}

	// Explicit legacy opt-in: widens to legacy RSA only (classical ECDSA stays disabled).
	allowLegacyClassicalForTest(t)
	_, body = do(t, app, formReqNoBody("GET", PathDiscovery))
	d = decode(t, body)
	for _, want := range []string{algMLDSA65, "RS256", "RS512"} {
		if !containsStr(d["id_token_signing_alg_values_supported"], want) {
			t.Errorf("legacy-enabled discovery missing %s", want)
		}
	}
	for _, banned := range []string{"ES256", "ES384", "ES512"} {
		if containsStr(d["id_token_signing_alg_values_supported"], banned) {
			t.Errorf("discovery must never advertise retired ECDSA alg %s", banned)
		}
	}
}

func TestFederationAndWorkloadJWK_VerifyMLDSA65(t *testing.T) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mldsa65.GenerateKey: %v", err)
	}
	jwksBody, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "MLDSA",
			"alg": algMLDSA65,
			"use": "sig",
			"kid": "pq-cluster-1",
			"x":   base64.RawURLEncoding.EncodeToString(pub.Bytes()),
		}},
	})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}

	// 1. parseKeys decodes MLDSA65 JWK and verifyAssertion verifies an MLDSA65 workload assertion.
	keys, err := parseKeys(jwksBody)
	if err != nil {
		t.Fatalf("parseKeys(MLDSA65): %v", err)
	}
	now := nowFunc()
	wlTok := jwt.NewWithClaims(SigningMethodMLDSA65, &assertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://pq-cluster.example",
			Subject:   "system:serviceaccount:hanzo:worker",
			Audience:  jwt.ClaimStrings{"https://hanzo.id"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
	})
	wlTok.Header["kid"] = "pq-cluster-1"
	wlSigned, err := wlTok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign workload assertion: %v", err)
	}
	set := map[string]*cluster{
		"https://pq-cluster.example": {
			iss:   "https://pq-cluster.example",
			keys:  keys,
			until: now.Add(time.Hour),
		},
	}
	wlClaims, err := verifyAssertion(wlSigned, []string{"https://hanzo.id"}, nil, set)
	if err != nil {
		t.Fatalf("verifyAssertion(MLDSA65): %v", err)
	}
	if wlClaims.Subject != "system:serviceaccount:hanzo:worker" {
		t.Fatalf("workload subject = %q", wlClaims.Subject)
	}

	// 2. Federated OIDC id_token signed with MLDSA65 verifies against external JWKS.
	ResetIdPCache()
	t.Cleanup(ResetIdPCache)
	prevClient := federationHTTPClient
	federationHTTPClient = &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(func() { federationHTTPClient = prevClient })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer srv.Close()

	idTok := jwt.NewWithClaims(SigningMethodMLDSA65, &idTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://pq-idp.example",
			Subject:   "pq-user-42",
			Audience:  jwt.ClaimStrings{"hanzo-client"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
		Nonce: "nonce-pq",
	})
	idTok.Header["kid"] = "pq-cluster-1"
	idSigned, err := idTok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign id_token: %v", err)
	}
	fedClaims, err := verifyIDToken(context.Background(), idSigned, srv.URL, "https://pq-idp.example", "hanzo-client", "nonce-pq", now)
	if err != nil {
		t.Fatalf("verifyIDToken(MLDSA65): %v", err)
	}
	if fedClaims.Subject != "pq-user-42" {
		t.Fatalf("federated subject = %q, want pq-user-42", fedClaims.Subject)
	}

	// 3. IETF draft-ietf-jose-pq-algs AKP / ML-DSA-65 JWK with Go 1.27 crypto/mldsa.
	akpPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	akpJWKS, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "AKP",
			"alg": policy.AlgMLDSA65,
			"use": "sig",
			"kid": "akp-cluster-1",
			"pub": base64.RawURLEncoding.EncodeToString(akpPriv.PublicKey().Bytes()),
		}},
	})
	if err != nil {
		t.Fatalf("marshal akp jwks: %v", err)
	}
	akpKeys, err := parseKeys(akpJWKS)
	if err != nil {
		t.Fatalf("parseKeys(AKP ML-DSA-65): %v", err)
	}
	akpTok := jwt.NewWithClaims(policy.SigningMethodMLDSA65, &assertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://akp-cluster.example",
			Subject:   "system:serviceaccount:hanzo:akp-worker",
			Audience:  jwt.ClaimStrings{"https://hanzo.id"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
	})
	akpTok.Header["kid"] = "akp-cluster-1"
	akpSigned, err := akpTok.SignedString(akpPriv)
	if err != nil {
		t.Fatalf("sign AKP workload assertion: %v", err)
	}
	akpSet := map[string]*cluster{
		"https://akp-cluster.example": {
			iss:   "https://akp-cluster.example",
			keys:  akpKeys,
			until: now.Add(time.Hour),
		},
	}
	akpClaims, err := verifyAssertion(akpSigned, []string{"https://hanzo.id"}, nil, akpSet)
	if err != nil {
		t.Fatalf("verifyAssertion(AKP ML-DSA-65): %v", err)
	}
	if akpClaims.Subject != "system:serviceaccount:hanzo:akp-worker" {
		t.Fatalf("akp workload subject = %q", akpClaims.Subject)
	}
}
