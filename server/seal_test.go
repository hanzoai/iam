// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server_test

import (
	"context"
	"crypto/mldsa"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/keyring"
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/pkg/schema"
	iamserver "hanzo.ai/iam/server"
)

func TestRequireSigningNeedsTheSealKey(t *testing.T) {
	db := store(t)
	cert(t, db, "admin", "cert-live")
	keyring.Set("cert-live", material)
	held := keyring.Load(keyring.Seal)
	t.Cleanup(func() {
		keyring.Forget("cert-live")
		keyring.Set(keyring.Seal, held)
	})
	keyring.Forget(keyring.Seal)
	t.Setenv(keyring.EnvDir, "")

	err := iamserver.RequireSigning(context.Background(), db)
	if err == nil || !strings.Contains(err.Error(), "seal key") {
		t.Fatalf("a process with no seal key: %v", err)
	}
}

// A KeyProvider supplies the signing keys, not the seal key: a process that has
// a store still needs it.
func TestRequireSigningWithAKeyProviderNeedsTheSealKey(t *testing.T) {
	db := store(t)
	held := keyring.Load(keyring.Seal)
	t.Cleanup(func() {
		iamserver.UseKeyProvider(nil)
		keyring.Set(keyring.Seal, held)
	})
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	iamserver.UseKeyProvider(&kmsMockProvider{
		sk:   &iamserver.SigningKey{Kid: "cert-kms", Alg: schema.AlgMLDSA65, Signer: kmsMockSigner{sk: sk}},
		pubs: []iamserver.PublicKey{{Kid: "cert-kms", Alg: schema.AlgMLDSA65, Key: sk.PublicKey()}},
	})
	keyring.Forget(keyring.Seal)
	t.Setenv(keyring.EnvDir, "")

	err = iamserver.RequireSigning(context.Background(), db)
	if err == nil || !strings.Contains(err.Error(), "seal key") {
		t.Fatalf("a process with no seal key: %v", err)
	}
}
