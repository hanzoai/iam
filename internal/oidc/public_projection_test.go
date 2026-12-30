// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"

	"hanzo.ai/iam/pkg/schema"
)

func TestPublicProjectionMatchesPlatform(t *testing.T) {
	const issuer = "https://hanzo.ai"
	// Synthetic public encoding only. No signer or keyring.
	c := PublicCert{Issuer: issuer, Owner: "admin", Name: "signing", Algorithm: "MLDSA65", Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PUBLIC KEY", Bytes: bytes.Repeat([]byte{3}, 1952)}))}
	if len(c.Certificate) != 2713 {
		t.Fatal("unexpected canonical public PEM length")
	}
	b, tag, err := EncodePublicProjection(issuer, []PublicCert{c})
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := certToJWK(&schema.Cert{Owner: c.Owner, Name: c.Name, CryptoAlgorithm: c.Algorithm, Certificate: c.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	want, etag, err := encodePlatformDocument([]any{jwk})
	if err != nil || !bytes.Equal(b, want) || tag != etag || tag == "" {
		t.Fatal("publication differs from canonical platform")
	}
	platform := c
	platform.Scope = "JWT"
	if body, etag, err := EncodePublicProjection(issuer, []PublicCert{platform}); err != nil || !bytes.Equal(body, want) || etag != tag {
		t.Fatal("canonical JWT projection diverged")
	}

	for _, change := range []func(*PublicCert){
		func(c *PublicCert) { c.Scope = schema.CertTenant },
		func(c *PublicCert) { c.Scope = schema.CertDelegation },
		func(c *PublicCert) { c.Scope = "unexpected" },
		func(c *PublicCert) { c.Scope = "jwt" },
		func(c *PublicCert) { c.Scope = "JWT " },
		func(c *PublicCert) { c.Owner = "foreign" },
		func(c *PublicCert) { c.Type = "sSl" },
		func(c *PublicCert) { c.Issuer += "/other" },
		func(c *PublicCert) { c.Name = "" },
		func(c *PublicCert) { c.Certificate = "malformed" },
		func(c *PublicCert) { c.Certificate = strings.ReplaceAll(c.Certificate, "MLDSA65", "MLDSA44") },
		func(c *PublicCert) { c.Certificate = strings.ReplaceAll(c.Certificate, "PUBLIC", "OTHERX") },
		func(c *PublicCert) { c.Certificate += "trailing" },
		func(c *PublicCert) { c.Certificate += c.Certificate },
		func(c *PublicCert) { c.Certificate = strings.TrimSuffix(c.Certificate, "\n") },
		func(c *PublicCert) { c.Certificate = strings.ReplaceAll(c.Certificate, "\n", "\r\n") },
		func(c *PublicCert) { c.Certificate = strings.Replace(c.Certificate, "\n", "\nHeader: test\n\n", 1) },
		func(c *PublicCert) { c.Algorithm = "RS256" },
	} {
		bad := c
		change(&bad)
		if b, etag, err := EncodePublicProjection(issuer, []PublicCert{bad}); err == nil || len(b) > 0 || etag != "" {
			t.Fatal("invalid row published")
		}
	}
	first := c
	first.Name = "earlier"
	for _, bad := range [][]PublicCert{nil, {c, c}, {c, first}, make([]PublicCert, 65)} {
		if _, _, err := EncodePublicProjection(issuer, bad); err == nil {
			t.Fatal("accepted invalid key set")
		}
	}
}

// Test only the canonical metadata predicate. Opted-in RSA can satisfy that
// predicate even under default policy; an actual public projection must still
// reject that deployment until an operator has established exact parity.
func TestPublicProjectionEligibility(t *testing.T) {
	if LegacyClassicalCryptoAllowed() {
		t.Fatal("requires default policy")
	}
	for _, tc := range []struct {
		alg           string
		opt, eligible bool
	}{
		{"ml-dsa-65", false, true}, {"RS256", false, false}, {"RS512", true, true}, {"RSA", true, false}, {"ES256", true, false},
	} {
		c := &schema.Cert{Owner: "admin", Name: "platform", Scope: "JWT", Certificate: "synthetic", CryptoAlgorithm: tc.alg, LegacyInterop: tc.opt}
		if isSigningCert(c) != tc.eligible {
			t.Fatalf("eligibility mismatch for %s", tc.alg)
		}
	}
}
