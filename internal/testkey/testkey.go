// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package testkey makes ML-DSA-65 signing keys for tests and writes them the way the
// deployment mounts them: a private AKP JWK for the keyring, a public AKP JWK for the
// Cert row's Certificate.
package testkey

import (
	"crypto/mldsa"
	"encoding/json"
	"testing"

	policy "hanzo.ai/authz"
)

// New makes a fresh ML-DSA-65 key.
func New(t testing.TB) *mldsa.PrivateKey {
	t.Helper()
	k, err := policy.GenerateKey()
	if err != nil {
		t.Fatalf("mldsa-65 key: %v", err)
	}
	return k
}

// Private is the key's private AKP JWK, the material a Cert's key file holds.
func Private(k *mldsa.PrivateKey) string { return marshal(policy.PrivateJWK("", k)) }

// Public is the key's public AKP JWK, a Cert's published Certificate.
func Public(k *mldsa.PrivateKey) string { return marshal(policy.PublicJWK("", k.PublicKey())) }

// FromJWKS reads the ML-DSA-65 verification key of one JWKS entry the way a relying
// party does: through the registered AKP form, and nothing else.
func FromJWKS(t testing.TB, entry map[string]any) *mldsa.PublicKey {
	t.Helper()
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	j, err := policy.ParseJWK(raw)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := j.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func marshal(j policy.JWK) string {
	b, err := json.Marshal(j)
	if err != nil {
		panic(err)
	}
	return string(b)
}
