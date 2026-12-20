// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package certs

import (
	"context"
	"testing"

	"hanzo.ai/iam/pkg/schema"
)

// A signing cert is ML-DSA-65 and no other; a TLS cert is left alone.
func TestCreate_OnlyMLDSA65Signs(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	for _, alg := range []string{"RS256", "RS512", "ES256", "PS256", "MLDSA65", "none", "EdDSA"} {
		if _, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "cert-bad-" + alg, CryptoAlgorithm: alg}); err == nil {
			t.Errorf("a signing cert of %q was created", alg)
		} else if got := status(t, err); got != 400 {
			t.Errorf("%q: status %d, want 400", alg, got)
		}
	}
	got, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "cert-default-pq"})
	if err != nil {
		t.Fatalf("create with no algorithm: %v", err)
	}
	if got.CryptoAlgorithm != schema.AlgMLDSA65 || got.Type != "jwk" {
		t.Fatalf("a default cert is %q %q, want ML-DSA-65 jwk", got.CryptoAlgorithm, got.Type)
	}
	if _, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "tls-domain", Type: "SSL", CryptoAlgorithm: "RSA"}); err != nil {
		t.Fatalf("a TLS cert: %v", err)
	}
}

// A PUT does not turn a signing cert into another algorithm: the row would stay in the key set
// and sign nothing.
func TestUpdate_AnAlgorithmDoesNotChange(t *testing.T) {
	h := handler(t)
	ctx := context.Background()
	if _, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "cert-zoo-pq"}); err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"RS256", "ES256", "EdDSA", "MLDSA65"} {
		if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: "cert-zoo-pq", CryptoAlgorithm: alg}); err == nil {
			t.Errorf("a PUT moved a signing cert to %q", alg)
		} else if got := status(t, err); got != 400 {
			t.Errorf("%q: status %d, want 400", alg, got)
		}
	}
	if got := raw(t, h, "admin", "cert-zoo-pq"); got.CryptoAlgorithm != schema.AlgMLDSA65 {
		t.Fatalf("algorithm is now %q", got.CryptoAlgorithm)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: "cert-zoo-pq", CryptoAlgorithm: schema.AlgMLDSA65, DisplayName: "Zoo"}); err != nil {
		t.Fatalf("the same algorithm: %v", err)
	}
}
