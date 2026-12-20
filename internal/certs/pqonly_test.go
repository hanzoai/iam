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
		if _, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "cert-bad-legacy-" + alg, CryptoAlgorithm: alg, LegacyInterop: true}); err == nil {
			t.Errorf("a signing cert of %q with a legacy opt-in was created", alg)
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
