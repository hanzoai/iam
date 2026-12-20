// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/mldsa"
	"errors"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// ML-DSA-65 (FIPS 204, NIST security level 3) in its registered JOSE form
// (draft-ietf-cose-dilithium): the JWS `alg` is "ML-DSA-65", the key is an AKP JWK
// whose `pub` is the public key and whose private form adds `priv`, the 32-byte
// seed, and the signature is pure ML-DSA over the JWS signing input with the empty
// context. The signing method, the JWK encoding and its validation are hanzo.ai/authz's:
// the ONE implementation the issuer signs with and every verifier reads with, so a
// token this package signs verifies in every service for exactly the same reason.
//
// A Cert's key material is the AKP JWK as JSON: the private JWK is what the
// deployment mounts (internal/keyring), the public JWK is what the row's Certificate
// publishes.

// algMLDSA65 is the JOSE `alg` carried in the JWT header and advertised in
// discovery and the JWKS.
const algMLDSA65 = schema.AlgMLDSA65

// SigningMethodMLDSA65 is the shared, stateless ML-DSA-65 signing method.
var SigningMethodMLDSA65 = policy.SigningMethodMLDSA65

// isMLDSACert reports whether a Cert is an ML-DSA-65 signing cert.
func isMLDSACert(cert *schema.Cert) bool {
	return cert != nil && cert.CryptoAlgorithm == algMLDSA65
}

// parseMLDSAPrivateKey reads an ML-DSA-65 signing key from a private AKP JWK.
func parseMLDSAPrivateKey(material string) (*mldsa.PrivateKey, error) {
	j, err := policy.ParseJWK([]byte(material))
	if err != nil {
		return nil, err
	}
	return j.PrivateKey()
}

// parseMLDSAPublicKey reads an ML-DSA-65 verification key from an AKP JWK.
func parseMLDSAPublicKey(material string) (*mldsa.PublicKey, error) {
	j, err := policy.ParseJWK([]byte(material))
	if err != nil {
		return nil, err
	}
	return j.PublicKey()
}

// mldsaPublicFromCert returns the ML-DSA-65 public key for a cert: the published
// Certificate when present, else the public half of the mounted private key (a dev
// cert that stores only the key). It never returns private material.
func mldsaPublicFromCert(cert *schema.Cert) (*mldsa.PublicKey, error) {
	if cert.Certificate != "" {
		return parseMLDSAPublicKey(cert.Certificate)
	}
	if cert.PrivateKey == "" {
		return nil, errors.New("mldsa: cert has neither a published key nor a private key")
	}
	sk, err := parseMLDSAPrivateKey(cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey(), nil
}
