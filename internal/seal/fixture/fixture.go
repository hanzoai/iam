// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package fixture stages a random seal key in a test binary that imports it.
package fixture

import (
	"crypto/rand"
	"encoding/base64"

	"hanzo.ai/iam/internal/keyring"
)

func init() {
	raw := make([]byte, 32)
	rand.Read(raw)
	keyring.Set(keyring.Seal, "test "+base64.StdEncoding.EncodeToString(raw))
}
