// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server

// ReadBufferSize is the per-connection HTTP header read buffer size required
// for post-quantum ML-DSA-65 (FIPS 204) bearer tokens. A single ML-DSA-65
// signature is 3,309 bytes raw (~4,412 bytes base64url), which exceeds
// fasthttp's default 4 KiB buffer once Authorization, Cookie, and standard
// request headers are included.
const ReadBufferSize = 16 * 1024
