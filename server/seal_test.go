// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server_test

import (
	"context"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/keyring"
	_ "hanzo.ai/iam/internal/seal/fixture"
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
