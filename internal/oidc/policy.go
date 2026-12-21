// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"sync/atomic"

	"hanzo.ai/iam/pkg/schema"
)

// CryptoPolicy controls which JWT signing and verification algorithms IAM
// permits at runtime.
//
// The zero value enforces native post-quantum ML-DSA-65 (FIPS 204) ONLY for
// both token signing and token verification.
//
// WARNING: Setting AllowLegacyClassicalCrypto to true widens JWT signing,
// JWKS publication, OIDC discovery, and token verification to include legacy
// classical algorithms (RS256, RS512, ES256, ES384, ES512). Classical RSA and
// ECDSA signatures are vulnerable to quantum attack (Shor's algorithm) and
// should only be enabled transiently while rotating off existing classical
// keys or for relying parties that cannot yet verify FIPS 204 ML-DSA-65.
type CryptoPolicy struct {
	// AllowLegacyClassicalCrypto explicitly opts this process into accepting
	// and signing with legacy classical JWT algorithms (RS256, RS512, ES256,
	// ES384, ES512). Default false: native post-quantum MLDSA65 only.
	AllowLegacyClassicalCrypto bool
}

// ErrLegacyClassicalDisabled is returned when signing or verifying with a
// legacy classical algorithm (RSA/ECDSA) without explicit opt-in.
var ErrLegacyClassicalDisabled = errors.New("oidc: legacy classical signing algorithm is disabled; use MLDSA65 (default) or explicitly opt in")

var legacyClassicalEnabled atomic.Bool

// SetCryptoPolicy installs the process-wide JWT cryptographic algorithm policy.
// The default is pure post-quantum ML-DSA-65 (AllowLegacyClassicalCrypto: false).
// Call once at boot before serving (or via server.SetCryptoPolicy).
func SetCryptoPolicy(p CryptoPolicy) {
	legacyClassicalEnabled.Store(p.AllowLegacyClassicalCrypto)
}

// CurrentCryptoPolicy returns the active JWT cryptographic algorithm policy.
func CurrentCryptoPolicy() CryptoPolicy {
	return CryptoPolicy{AllowLegacyClassicalCrypto: legacyClassicalEnabled.Load()}
}

// LegacyClassicalCryptoAllowed reports whether legacy classical JWT algorithms
// (RS256, RS512, ES256, ES384, ES512) are explicitly enabled on this process.
func LegacyClassicalCryptoAllowed() bool {
	return legacyClassicalEnabled.Load()
}

// pqAcceptedAlgs is the default closed set of JWT algorithms: native
// post-quantum ML-DSA-65 (FIPS 204) only.
var pqAcceptedAlgs = []string{algMLDSA65}

// legacyAcceptedAlgs adds quantum-vulnerable legacy RSA algorithms when
// CryptoPolicy.AllowLegacyClassicalCrypto is explicitly enabled for external
// OAuth legacy clients. Classical NIST ECDSA (ES256/ES384/ES512) is disabled.
var legacyAcceptedAlgs = []string{algMLDSA65, "RS256", "RS512"}

// acceptedAlgsFor returns the closed JWT algorithm allowlist for policy p.
// Default (zero policy): Pure-PQ MLDSA65 only.
func acceptedAlgsFor(p CryptoPolicy) []string {
	if p.AllowLegacyClassicalCrypto {
		return legacyAcceptedAlgs
	}
	return pqAcceptedAlgs
}

// acceptedAlgs returns the active closed JWT algorithm allowlist.
func acceptedAlgs() []string {
	return acceptedAlgsFor(CurrentCryptoPolicy())
}

// classicalCertAllowed reports whether a classical (RSA/ECDSA) Cert may sign or
// publish in JWKS under the active policy: either the Cert itself carries the
// explicit LegacyInterop opt-in, or the process explicitly opted into legacy
// classical crypto (e.g. during rotation off pre-existing classical rows).
func classicalCertAllowed(cert *schema.Cert) bool {
	return (cert != nil && cert.LegacyInterop) || LegacyClassicalCryptoAllowed()
}

// isAllowedSigningAlg reports whether cert's declared CryptoAlgorithm is a
// recognized JWT signing algorithm permitted under the active policy.
func isAllowedSigningAlg(cert *schema.Cert) bool {
	if cert == nil {
		return false
	}
	alg := schema.NormalizeCryptoAlgorithm(cert.CryptoAlgorithm)
	if alg == algMLDSA65 {
		return true
	}
	return signingAlgs[alg] && classicalCertAllowed(cert)
}
