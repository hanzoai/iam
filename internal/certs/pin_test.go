// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package certs

import (
	"context"
	"encoding/json"
	"testing"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

type pair struct{ public, private string }

// jwkPair is an ML-DSA-65 key as the AKP JWKs a deployment mounts and a row pins.
func jwkPair(t *testing.T, name string) pair {
	t.Helper()
	sk, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := json.Marshal(policy.PublicJWK(name, sk.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := json.Marshal(policy.PrivateJWK(name, sk))
	if err != nil {
		t.Fatal(err)
	}
	return pair{string(pub), string(priv)}
}

func pinned(t *testing.T, h *Handler, name string) string {
	t.Helper()
	return raw(t, h, "admin", name).Certificate
}

// The API writes a platform cert's public key only when it is the one of the key this process
// holds for it, as the seed does: a row that disagrees with the mount makes every pod refuse to
// start, and there is no way back from it but another write.
func TestAPIPinsOnlyTheMountedKey(t *testing.T) {
	h := handler(t)
	ctx := context.Background()
	const name = "cert-hanzo-pq"
	mine, other := jwkPair(t, name), jwkPair(t, name)
	base := func(public string) *schema.Cert {
		return &schema.Cert{Owner: "admin", Name: name, Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65, Certificate: public}
	}

	if _, err := h.Create(ctx, base(mine.public)); status(t, err) != 409 {
		t.Fatalf("a key nothing mounts was pinned on create: %v", err)
	}
	keyring.Set(name, mine.private)
	t.Cleanup(func() { keyring.Forget(name) })
	if _, err := h.Create(ctx, base(other.public)); status(t, err) != 400 {
		t.Fatalf("another key was pinned on create: %v", err)
	}
	if _, err := h.Create(ctx, base("garbage")); status(t, err) != 400 {
		t.Fatalf("garbage was pinned on create: %v", err)
	}
	if _, err := h.Create(ctx, base("")); err != nil {
		t.Fatalf("create with no key: %v", err)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: name, Certificate: other.public}); status(t, err) != 400 {
		t.Fatalf("another key was pinned on update: %v", err)
	}
	if got := pinned(t, h, name); got != "" {
		t.Fatalf("a refused write left %q", got)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: name, Certificate: mine.public}); err != nil {
		t.Fatalf("the mounted key: %v", err)
	}
	if got := pinned(t, h, name); got != mine.public {
		t.Fatalf("the mounted key did not pin: %q", got)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: name, Certificate: mine.public, DisplayName: "x"}); err != nil {
		t.Fatalf("a read written back: %v", err)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: name, Certificate: other.public}); status(t, err) != 400 {
		t.Fatalf("a pinned key was replaced by another: %v", err)
	}
}

// A signing cert does not become a TLS certificate by a PUT: it would leave the key set while it
// still signs.
func TestAPIDoesNotChangeWhatACertIs(t *testing.T) {
	h := handler(t)
	ctx := context.Background()
	if _, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "cert-lux-pq", Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Update(ctx, &schema.Cert{Owner: "admin", Name: "cert-lux-pq", Type: "SSL"}); status(t, err) != 400 {
		t.Fatalf("a signing cert was made a TLS cert: %v", err)
	}
	if got := raw(t, h, "admin", "cert-lux-pq"); got.Type != "jwk" {
		t.Fatalf("type is now %q", got.Type)
	}
}
