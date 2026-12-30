// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"encoding/pem"
	"errors"
	"strings"
	"unicode/utf8"

	"hanzo.ai/iam/pkg/schema"
)

// PublicCert deliberately cannot carry account, access or signing credentials.
// Source rows come exclusively from the authority's ordered public projection.
type PublicCert struct {
	Issuer, Owner, Name, Scope, Type, Algorithm, Certificate string
}

// EncodePublicProjection shares the platform selection and JWK encoding rules.
// A malformed or ambiguous projection must never replace a previous key set.
// This API never consults the keyring, performs a store read or caches a document.
func EncodePublicProjection(issuer string, rows []PublicCert) ([]byte, string, error) {
	invalid := errors.New("unconfirmed platform JWKS projection")
	if issuer == "" || len(rows) == 0 || len(rows) > 64 || CurrentCryptoPolicy().AllowLegacyClassicalCrypto {
		return nil, "", invalid
	}
	keys := make([]any, 0, len(rows))
	previous := ""
	for _, r := range rows {
		if r.Issuer != issuer || r.Name <= previous || len(r.Name) > 256 || !utf8.ValidString(r.Name) || strings.TrimSpace(r.Name) != r.Name ||
			(r.Scope != "" && r.Scope != "JWT") || schema.NormalizeCryptoAlgorithm(r.Algorithm) != algMLDSA65 || !canonicalProjectionPEM(r.Certificate) {
			return nil, "", invalid
		}
		cert := &schema.Cert{Owner: r.Owner, Name: r.Name, Scope: r.Scope, Type: r.Type, CryptoAlgorithm: r.Algorithm, Certificate: r.Certificate}
		if !isSigningCert(cert) {
			return nil, "", invalid
		}
		// Only enter the canonical encoder after the public form has parsed.
		// The regular signer path can also derive public keys from mounted keys.
		if _, err := parseMLDSA65PublicKey(cert.Certificate); err != nil {
			return nil, "", invalid
		}
		jwk, err := certToJWK(cert)
		if err != nil {
			return nil, "", invalid
		}
		keys = append(keys, jwk)
		previous = r.Name
	}
	return encodePlatformDocument(keys)
}

// The projection accepts only the exact IAM public encoding. Check the label
// before decoding, then reject headers, skipped prefixes, noncanonical line
// breaks, extra blocks, and trailing material before entering the IAM parser.
func canonicalProjectionPEM(s string) bool {
	const label = "MLDSA65 PUBLIC KEY"
	if len(s) != 2713 || !strings.HasPrefix(s, "-----BEGIN "+label+"-----\n") {
		return false
	}
	b, tail := pem.Decode([]byte(s))
	return b != nil && b.Type == label && len(b.Headers) == 0 && len(b.Bytes) == 1952 && len(tail) == 0 && string(pem.EncodeToMemory(b)) == s
}
