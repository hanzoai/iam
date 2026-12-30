// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package publicjwks projects the platform issuer's ML-DSA-65 verification
// keys without mounting IAM's keyring or starting any signing routes.
package publicjwks

import "hanzo.ai/iam/internal/oidc"

// Row is one public certificate in the issuer's restricted SQL view.
type Row = oidc.PublicCert

// Encode returns the canonical JWKS body and ETag for a complete fresh read.
// The caller must independently pin the expected issuer, authorize the source,
// and supply 1..64 rows ordered by unique key ID under C collation.
func Encode(issuer string, rows []Row) ([]byte, string, error) {
	return oidc.EncodePublicProjection(issuer, rows)
}
