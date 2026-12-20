// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/mldsa"
	"encoding/json"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/testkey"
	"hanzo.ai/iam/pkg/schema"
)

// certkey resolves the PUBLIC half of a signing Cert and encodes it as a JWK.
// These tests pin the cert→public resolution across every material shape, the
// registered JOSE form of what is published, and the halves-agree guard that a
// rotation must not slip past.

// certPublicKey resolves the public half from every material shape a Cert row
// stores, and fails closed on the ones it cannot.
func TestCertPublicKey(t *testing.T) {
	sk := testkey.New(t)
	t.Run("from the mounted private key only", func(t *testing.T) {
		pub, err := certPublicKey(mldsaCert(t, "cert-pq"))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := any(pub).(*mldsa.PublicKey); !ok {
			t.Fatalf("pub type = %T, want *mldsa.PublicKey", pub)
		}
	})
	t.Run("from the published certificate", func(t *testing.T) {
		c := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: testkey.Public(sk)}
		pub, err := certPublicKey(c)
		if err != nil || !pub.Equal(sk.PublicKey()) {
			t.Fatalf("the published key was not read: %v", err)
		}
	})
	for name, c := range map[string]*schema.Cert{
		"nil":                   nil,
		"no material at all":    {CryptoAlgorithm: schema.AlgMLDSA65},
		"junk certificate":      {CryptoAlgorithm: schema.AlgMLDSA65, Certificate: "not-a-jwk"},
		"rs256 cert":            {CryptoAlgorithm: "RS256", PrivateKey: testkey.Private(sk)},
		"es256 cert":            {CryptoAlgorithm: "ES256", Certificate: testkey.Public(sk)},
		"retired spelling":      {CryptoAlgorithm: "MLDSA65", PrivateKey: testkey.Private(sk)},
		"no declared algorithm": {PrivateKey: testkey.Private(sk)},
		"a PEM, not a JWK":      {CryptoAlgorithm: schema.AlgMLDSA65, Certificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"},
	} {
		if _, err := certPublicKey(c); err == nil {
			t.Errorf("%s: a public key was resolved", name)
		}
	}
}

// certToJWK encodes the public key as the registered AKP JWK and nothing more.
func TestCertToJWK(t *testing.T) {
	c := mldsaCert(t, "cert-pq-jwk")
	jwk, err := certToJWK(c)
	if err != nil {
		t.Fatalf("certToJWK: %v", err)
	}
	if jwk["kty"] != "AKP" || jwk["alg"] != "ML-DSA-65" || jwk["use"] != "sig" || jwk["kid"] != c.Name {
		t.Fatalf("envelope = %v, want kty=AKP alg=ML-DSA-65 use=sig kid=%s", jwk, c.Name)
	}
	if pub, _ := jwk["pub"].(string); len(pub) != 2603 { // 1952 bytes, base64url unpadded
		t.Fatalf("pub is %d characters, want 2603", len(pub))
	}
	for _, field := range []string{"priv", "d", "x", "x5c", "n", "e"} {
		if _, has := jwk[field]; has {
			t.Errorf("the JWK carries %q", field)
		}
	}
	if raw, _ := json.Marshal(jwk); strings.Contains(strings.ToLower(string(raw)), "private") {
		t.Fatal("the JWK mentions private material")
	}
	if _, err := certToJWK(nil); err == nil {
		t.Fatal("nil cert accepted")
	}
	if _, err := certToJWK(&schema.Cert{Name: "cert-rsa", CryptoAlgorithm: "RS256", PrivateKey: testkey.Private(testkey.New(t))}); err == nil {
		t.Fatal("an RS256 cert was encoded")
	}
}

// SigningHalvesAgree reports whether a Cert's PUBLISHED and SIGNING halves are
// the same key, and fails closed on material it cannot compare.
func TestSigningHalvesAgree(t *testing.T) {
	sk, other := testkey.New(t), testkey.New(t)
	match := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: testkey.Public(sk), PrivateKey: testkey.Private(sk)}
	mismatch := &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: testkey.Public(other), PrivateKey: testkey.Private(sk)}

	cases := []struct {
		name    string
		cert    *schema.Cert
		want    bool
		wantErr bool
	}{
		{"nil cert", nil, true, false},
		{"empty certificate", &schema.Cert{PrivateKey: testkey.Private(sk)}, true, false},
		{"empty private key", &schema.Cert{Certificate: testkey.Public(sk)}, true, false},
		{"halves agree", match, true, false},
		{"halves disagree", mismatch, false, false},
		{"certificate not a JWK", &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: "nope", PrivateKey: testkey.Private(sk)}, false, true},
		{"private key not a JWK", &schema.Cert{CryptoAlgorithm: schema.AlgMLDSA65, Certificate: testkey.Public(sk), PrivateKey: "nope"}, false, true},
		{"not an ML-DSA-65 cert", &schema.Cert{CryptoAlgorithm: "RS256", Certificate: testkey.Public(sk), PrivateKey: testkey.Private(sk)}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SigningHalvesAgree(tc.cert)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got agree=%v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("SigningHalvesAgree: %v", err)
			}
			if got != tc.want {
				t.Fatalf("agree = %v, want %v", got, tc.want)
			}
		})
	}
}
