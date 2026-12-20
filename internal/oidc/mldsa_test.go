// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/iam/internal/testkey"
	"hanzo.ai/iam/pkg/schema"
)

// ML-DSA-65 (FIPS 204) in its registered JOSE form: alg "ML-DSA-65", an AKP JWK
// whose private half is the 32-byte seed. These tests pin the key-material parsing,
// the cert→public resolution, and that a token this package signs carries the
// registered header and verifies under the published key.

func TestParseMLDSAKeys(t *testing.T) {
	sk := testkey.New(t)
	pubJWK, privJWK := testkey.Public(sk), testkey.Private(sk)

	t.Run("private round-trip", func(t *testing.T) {
		got, err := parseMLDSAPrivateKey(privJWK)
		if err != nil {
			t.Fatalf("parse private: %v", err)
		}
		if !got.PublicKey().Equal(sk.PublicKey()) {
			t.Fatal("parsed private key does not carry the original public half")
		}
	})
	t.Run("public round-trip", func(t *testing.T) {
		got, err := parseMLDSAPublicKey(pubJWK)
		if err != nil {
			t.Fatalf("parse public: %v", err)
		}
		if !got.Equal(sk.PublicKey()) {
			t.Fatal("parsed public key differs")
		}
	})
	t.Run("a public JWK is no signing key", func(t *testing.T) {
		if _, err := parseMLDSAPrivateKey(pubJWK); err == nil {
			t.Fatal("a public JWK parsed as a private key")
		}
	})

	// Everything that is not exactly the registered AKP form is refused: the retired
	// spellings, raw bytes, PEM, a seed of the wrong length, a private half that is
	// not the public half's.
	other := testkey.New(t)
	var mixed map[string]any
	_ = json.Unmarshal([]byte(privJWK), &mixed)
	var otherJWK map[string]any
	_ = json.Unmarshal([]byte(testkey.Private(other)), &otherJWK)
	mixed["pub"] = otherJWK["pub"]
	mixedJSON, _ := json.Marshal(mixed)

	for name, material := range map[string]string{
		"empty":                "",
		"garbage":              "@@@",
		"std base64 raw bytes": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		"pem":                  "-----BEGIN MLDSA65 PRIVATE KEY-----\nAAAA\n-----END MLDSA65 PRIVATE KEY-----",
		"retired kty and alg":  strings.NewReplacer(`"kty":"AKP"`, `"kty":"MLDSA"`, `"alg":"ML-DSA-65"`, `"alg":"MLDSA65"`).Replace(privJWK),
		"wrong alg":            strings.Replace(privJWK, `"alg":"ML-DSA-65"`, `"alg":"ML-DSA-44"`, 1),
		"short seed":           strings.Replace(privJWK, `"priv":"`, `"priv":"AA`, 1)[:len(privJWK)-4] + `AA"}`,
		"pub and priv differ":  string(mixedJSON),
	} {
		if _, err := parseMLDSAPrivateKey(material); err == nil {
			t.Errorf("%s: parsed as a private key", name)
		}
	}
	for name, material := range map[string]string{
		"empty":               "",
		"garbage":             "@@@",
		"raw bytes":           base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()),
		"retired kty and alg": strings.NewReplacer(`"kty":"AKP"`, `"kty":"MLDSA"`, `"alg":"ML-DSA-65"`, `"alg":"MLDSA65"`).Replace(pubJWK),
		"short pub":           strings.Replace(pubJWK, `"pub":"`, `"pub":"AA`, 1),
	} {
		if _, err := parseMLDSAPublicKey(material); err == nil {
			t.Errorf("%s: parsed as a public key", name)
		}
	}
}

// mldsaPublicFromCert reads the published half when present and derives it from the
// private key otherwise; a published half that does not parse is an error, never
// silently replaced by the private key's.
func TestMLDSAPublicFromCert(t *testing.T) {
	sk := testkey.New(t)
	t.Run("from published certificate", func(t *testing.T) {
		c := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: testkey.Public(sk), PrivateKey: "ignored-because-published-present"}
		got, err := mldsaPublicFromCert(c)
		if err != nil || !got.Equal(sk.PublicKey()) {
			t.Fatalf("published half not returned: %v", err)
		}
	})
	t.Run("derived from private key", func(t *testing.T) {
		c := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, PrivateKey: testkey.Private(sk)}
		got, err := mldsaPublicFromCert(c)
		if err != nil || !got.Equal(sk.PublicKey()) {
			t.Fatalf("derived public half differs: %v", err)
		}
	})
	t.Run("a bad published half is an error", func(t *testing.T) {
		c := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: "not-decodable", PrivateKey: testkey.Private(sk)}
		if _, err := mldsaPublicFromCert(c); err == nil {
			t.Fatal("an unparseable published key was replaced by the signing key's")
		}
	})
	t.Run("no material errors", func(t *testing.T) {
		if _, err := mldsaPublicFromCert(&schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65}); err == nil {
			t.Fatal("a cert with no material was accepted")
		}
		if _, err := mldsaPublicFromCert(&schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, PrivateKey: "@@@"}); err == nil {
			t.Fatal("a cert with unusable material was accepted")
		}
	})
}

// isMLDSACert matches the registered name exactly: it is an identifier, not a label.
func TestIsMLDSACert(t *testing.T) {
	for alg, want := range map[string]bool{
		"ML-DSA-65": true,
		"ml-dsa-65": false,
		"MLDSA65":   false,
		"mldsa65":   false,
		"ML-DSA-44": false,
		"RS256":     false,
		"ES256":     false,
		"":          false,
	} {
		if got := isMLDSACert(&schema.Cert{CryptoAlgorithm: alg}); got != want {
			t.Errorf("isMLDSACert(%q) = %v, want %v", alg, got, want)
		}
		if got := isSigningAlg(alg); alg == "ml-dsa-65" || alg == "MLDSA65" || alg == "mldsa65" || alg == "ML-DSA-44" {
			if got {
				t.Errorf("isSigningAlg(%q) accepted a spelling that is not the registered name", alg)
			}
		}
	}
	if isMLDSACert(nil) {
		t.Fatal("nil cert reported as ML-DSA")
	}
}

// A Signer built from an ML-DSA-65 key writes the registered header and signs a
// token the published key verifies, and nothing signed under a different alg
// header verifies under it.
func TestMLDSASignerHeaderAndRoundTrip(t *testing.T) {
	sk := testkey.New(t)
	s := NewMLDSASigner(sk, "cert-pq", "https://hanzo.id")
	if s.Alg() != "ML-DSA-65" {
		t.Fatalf("alg = %q, want ML-DSA-65", s.Alg())
	}
	raw, err := s.signTyped(jwt.MapClaims{"sub": "admin/alice"}, "")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	parts := strings.Split(raw, ".")
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h map[string]any
	_ = json.Unmarshal(hdr, &h)
	if h["alg"] != "ML-DSA-65" || h["kid"] != "cert-pq" || h["typ"] != "JWT" {
		t.Fatalf("header = %v", h)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) != 3309 {
		t.Fatalf("signature is %d bytes, want 3309 (FIPS 204 ML-DSA-65)", len(sig))
	}
	if _, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return sk.PublicKey(), nil }, jwt.WithValidMethods([]string{"ML-DSA-65"})); err != nil {
		t.Fatalf("verify under the published key: %v", err)
	}
	if _, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return testkey.New(t).PublicKey(), nil }, jwt.WithValidMethods([]string{"ML-DSA-65"})); err == nil {
		t.Fatal("verified under another key")
	}
}
