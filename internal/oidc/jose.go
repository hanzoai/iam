// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/mldsa"
	"errors"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// ML-DSA-65 in its registered JOSE form (draft-ietf-cose-dilithium): the JWS `alg` is
// "ML-DSA-65", the key is an AKP JWK whose `pub` is the public key and whose private
// form adds `priv`, the 32-byte seed, and the signature is pure ML-DSA over the JWS
// signing input with the empty context. The signing method, the JWK encoding and its
// validation are hanzo.ai/authz's: the one implementation the issuer signs with and
// every verifier reads with.
//
// A Cert holds this form when its Type is "jwk" (schema.Cert.JOSE). Its key material is
// the AKP JWK as JSON: the private JWK is what the deployment mounts (internal/keyring),
// the public JWK is the row's Certificate. A Cert of the first spelling (mldsa.go) keeps
// signing and publishing as it did, beside it, until the stage that removes it.

// algJOSE is the registered `alg` carried in the JWT header and advertised in
// discovery and the JWKS.
const algJOSE = schema.AlgJOSEMLDSA65

// joseMethod is the registered signing method: authz's, which verifies with a
// crypto/mldsa key and refuses any other key type, so a token naming this alg under a
// key of another spelling or family verifies nothing.
var joseMethod = policy.SigningMethodMLDSA65

// joseParsePrivate reads a signing key from a private AKP JWK.
func joseParsePrivate(material string) (*mldsa.PrivateKey, error) {
	j, err := policy.ParseJWK([]byte(material))
	if err != nil {
		return nil, err
	}
	return j.PrivateKey()
}

// joseParsePublic reads a verification key from an AKP JWK.
func joseParsePublic(material string) (*mldsa.PublicKey, error) {
	j, err := policy.ParseJWK([]byte(material))
	if err != nil {
		return nil, err
	}
	return j.PublicKey()
}

// josePublicFromCert returns the public key of a JOSE Cert: its published Certificate
// when present, else the public half of the mounted private key. It never returns
// private material.
func josePublicFromCert(cert *schema.Cert) (*mldsa.PublicKey, error) {
	if cert.Certificate != "" {
		return joseParsePublic(cert.Certificate)
	}
	if cert.PrivateKey == "" {
		return nil, errors.New("jose: cert has neither a published key nor a private key")
	}
	sk, err := joseParsePrivate(cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey(), nil
}
