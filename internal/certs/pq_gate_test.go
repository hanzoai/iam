// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package certs

import (
	"context"
	"strings"
	"testing"

	"hanzo.ai/iam/pkg/schema"
)

// Creating a signing cert without specifying CryptoAlgorithm MUST default to
// post-quantum MLDSA65 (FIPS 204).
func TestCreate_DefaultsToMLDSA65(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	got, err := h.Create(ctx, &schema.Cert{
		Owner: "admin",
		Name:  "cert-default-pq",
	})
	if err != nil {
		t.Fatalf("create with empty CryptoAlgorithm: %v", err)
	}
	if got.CryptoAlgorithm != schema.AlgMLDSA65 {
		t.Fatalf("CryptoAlgorithm = %q, want %q", got.CryptoAlgorithm, schema.AlgMLDSA65)
	}
	persisted := raw(t, h, "admin", "cert-default-pq")
	if persisted.CryptoAlgorithm != schema.AlgMLDSA65 {
		t.Fatalf("persisted CryptoAlgorithm = %q, want %q", persisted.CryptoAlgorithm, schema.AlgMLDSA65)
	}
	if persisted.LegacyInterop {
		t.Fatal("default PQ cert must have LegacyInterop = false")
	}
}

// Creating a cert with any legacy classical algorithm (RSA/ECDSA) without
// explicit LegacyInterop: true MUST fail closed with 400 Bad Request.
func TestCreate_RefusesLegacyClassicalWithoutOptIn(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	for _, alg := range []string{"RS256", "RS512", "rs256", "PS256", "RSA"} {
		t.Run(alg, func(t *testing.T) {
			_, err := h.Create(ctx, &schema.Cert{
				Owner:           "admin",
				Name:            "cert-blocked-" + strings.ToLower(alg),
				CryptoAlgorithm: alg,
			})
			if err == nil {
				t.Fatalf("Create with %q and LegacyInterop=false succeeded; want 400 refusal", alg)
			}
			if got := status(t, err); got != 400 {
				t.Fatalf("status = %d, want 400: %v", got, err)
			}
			if !strings.Contains(err.Error(), "legacyInterop") || !strings.Contains(err.Error(), "MLDSA65") {
				t.Errorf("error %q must name legacyInterop opt-in and MLDSA65 default", err.Error())
			}
		})
	}
	// Classical ECDSA is unconditionally disabled even with LegacyInterop: true.
	for _, alg := range []string{"ES256", "ES384", "ES512", "ECDSA", "P256"} {
		t.Run("ecdsa-always-disabled-"+alg, func(t *testing.T) {
			for _, legacy := range []bool{false, true} {
				_, err := h.Create(ctx, &schema.Cert{
					Owner:           "admin",
					Name:            "cert-ec-blocked-" + strings.ToLower(alg),
					CryptoAlgorithm: alg,
					LegacyInterop:   legacy,
				})
				if err == nil {
					t.Fatalf("Create with %q (LegacyInterop=%v) succeeded; want 400 refusal", alg, legacy)
				}
				if got := status(t, err); got != 400 {
					t.Fatalf("status = %d, want 400: %v", got, err)
				}
			}
		})
	}
}

// Creating a cert with a legacy classical algorithm WITH explicit
// LegacyInterop: true succeeds and records the opt-in flag.
func TestCreate_AllowsLegacyClassicalWithExplicitOptIn(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	for _, alg := range []string{"RS256", "RS512"} {
		t.Run(alg, func(t *testing.T) {
			name := "cert-legacy-" + strings.ToLower(alg)
			got, err := h.Create(ctx, &schema.Cert{
				Owner:           "admin",
				Name:            name,
				CryptoAlgorithm: alg,
				LegacyInterop:   true,
			})
			if err != nil {
				t.Fatalf("Create with %q + LegacyInterop=true failed: %v", alg, err)
			}
			if got.CryptoAlgorithm != alg || !got.LegacyInterop {
				t.Fatalf("got alg=%q legacyInterop=%v, want %q/true", got.CryptoAlgorithm, got.LegacyInterop, alg)
			}
		})
	}
}

// Updating a PQ cert to a legacy classical algorithm without LegacyInterop: true
// MUST fail closed; updating with LegacyInterop: true succeeds; metadata-only
// updates (empty CryptoAlgorithm) continue working.
func TestUpdate_GatesLegacyClassicalAlgorithmSwitch(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	if _, err := h.Create(ctx, &schema.Cert{
		Owner: "admin",
		Name:  "cert-pq-switch",
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	// Attempt to downgrade to RS256 without LegacyInterop: refused.
	for _, alg := range []string{"RS256", "RS512"} {
		_, err := h.Update(ctx, &schema.Cert{
			Owner:           "admin",
			Name:            "cert-pq-switch",
			CryptoAlgorithm: alg,
		})
		if err == nil {
			t.Fatalf("Update to %q without LegacyInterop succeeded; want 400 refusal", alg)
		}
		if got := status(t, err); got != 400 {
			t.Fatalf("Update to %q status = %d, want 400", alg, got)
		}
	}

	// Cert remains MLDSA65 after refused updates.
	if got := raw(t, h, "admin", "cert-pq-switch"); got.CryptoAlgorithm != schema.AlgMLDSA65 {
		t.Fatalf("cert algorithm mutated to %q after refused update", got.CryptoAlgorithm)
	}

	// Explicit opt-in allows switching to RS256.
	if _, err := h.Update(ctx, &schema.Cert{
		Owner:           "admin",
		Name:            "cert-pq-switch",
		CryptoAlgorithm: "RS256",
		LegacyInterop:   true,
	}); err != nil {
		t.Fatalf("Update to RS256 with LegacyInterop=true failed: %v", err)
	}
	got := raw(t, h, "admin", "cert-pq-switch")
	if got.CryptoAlgorithm != "RS256" || !got.LegacyInterop {
		t.Fatalf("after opt-in update: alg=%q legacyInterop=%v", got.CryptoAlgorithm, got.LegacyInterop)
	}
}

// TLS/SSL certs (Type: "SSL") are not JWT signing certs and are not forced to MLDSA65.
func TestCreate_SSLCertNotForcedToMLDSA65(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	got, err := h.Create(ctx, &schema.Cert{
		Owner:           "admin",
		Name:            "tls-domain",
		Type:            "SSL",
		CryptoAlgorithm: "RSA",
	})
	if err != nil {
		t.Fatalf("SSL cert create failed: %v", err)
	}
	if got.CryptoAlgorithm != "RSA" {
		t.Fatalf("SSL cert CryptoAlgorithm = %q, want RSA", got.CryptoAlgorithm)
	}
}
