// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package mfa_test

import (
	"hanzo.ai/iam/internal/seal"
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/pkg/schema"
)

// opened is u's authenticator secret, "" unless it is stored sealed.
func opened(u *schema.User) string {
	if !seal.Sealed(u.TotpSecret) {
		return ""
	}
	secret, _ := seal.Open(u.TotpSecret, u.Anchor(), seal.TOTP)
	return secret
}
