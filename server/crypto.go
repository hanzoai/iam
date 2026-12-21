// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server

import "hanzo.ai/iam/internal/oidc"

// ReadBufferSize is the per-connection HTTP header read buffer size required
// for post-quantum ML-DSA-65 (FIPS 204) bearer tokens. A single ML-DSA-65
// signature is 3,309 bytes raw (~4,412 bytes base64url), which exceeds
// fasthttp's default 4 KiB buffer once Authorization, Cookie, and standard
// request headers are included.
const ReadBufferSize = 16 * 1024

// CryptoPolicy controls which JWT signing and verification algorithms IAM
// permits. The zero value enforces native post-quantum ML-DSA-65 (FIPS 204)
// ONLY for both signing and verification.
//
// WARNING: Setting AllowLegacyClassicalCrypto to true exposes JWT signing,
// JWKS publication, discovery, and token verification to quantum-vulnerable
// legacy RSA algorithms (RS256, RS512). Keep it false (default) unless
// transiently required while rotating off legacy RSA keys or interoperating
// with relying parties that cannot yet verify MLDSA65. Classical ECDSA is
// disabled.
type CryptoPolicy = oidc.CryptoPolicy

// SetCryptoPolicy installs the process-wide JWT cryptographic algorithm policy.
// Default is pure post-quantum ML-DSA-65 (AllowLegacyClassicalCrypto: false).
// Call at boot before serving.
func SetCryptoPolicy(p CryptoPolicy) { oidc.SetCryptoPolicy(p) }

// CurrentCryptoPolicy returns the active JWT cryptographic algorithm policy.
func CurrentCryptoPolicy() CryptoPolicy { return oidc.CurrentCryptoPolicy() }
