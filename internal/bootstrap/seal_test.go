// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package bootstrap_test

import (
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
)

// signs reports whether pw is u's password.
func signs(u *schema.User, pw string) bool {
	ok, err := users.VerifyPassword(u, pw, "")
	return err == nil && ok
}
