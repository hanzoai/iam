// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"crypto/mldsa"
	"errors"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// certkey resolves the PUBLIC half of a signing Cert and encodes it as a JWK.
// It is the one place cert → public-key happens, shared by the JWKS endpoint
// (which publishes the key so relying parties can verify) and token
// verification (which checks a bearer against it). The public key is read from
// the Cert's published AKP JWK when present, else derived from the key pair;
// private material never crosses this boundary.

// certPublicKey returns an ML-DSA-65 Cert's public key. A Cert of any other
// algorithm has none: nothing here verifies under another.
func certPublicKey(cert *schema.Cert) (*mldsa.PublicKey, error) {
	if cert == nil {
		return nil, errors.New("jwks: nil cert")
	}
	if !isMLDSACert(cert) {
		return nil, errors.New("jwks: cert is not an " + algMLDSA65 + " signing cert")
	}
	return mldsaPublicFromCert(cert)
}

// certToJWK encodes a Cert's public key as its registered JOSE form, the AKP JWK
// {kty, alg, use:"sig", kid, pub}. kid is the Cert name, what token headers carry.
func certToJWK(cert *schema.Cert) (map[string]any, error) {
	pub, err := certPublicKey(cert)
	if err != nil {
		return nil, err
	}
	j := policy.PublicJWK(cert.Name, pub)
	return map[string]any{"kty": j.Kty, "alg": j.Alg, "use": j.Use, "kid": j.Kid, "pub": j.Pub}, nil
}

// SigningHalvesAgree reports whether a Cert's PUBLISHED half and its SIGNING half
// describe the same key.
//
// The JWKS publishes the public key derived from Certificate; the signer signs
// with PrivateKey (filled from the mount). Those are two independent pieces of
// material, and a rotation that swaps one without the other — a new certificate
// row against a still-mounted old key, or the reverse — leaves the JWKS
// advertising key A while every token is signed with key B, so every token
// verifies against a key that did not sign it and health checks stay green.
//
// When either half is absent there is nothing to disagree, so it reports true:
// an unmounted cert is caught by the signable check, not this one. When both are
// present it parses each INDEPENDENTLY — never deriving one from the other — and
// compares the public keys. A half that will not parse cannot be shown to agree,
// so it reports (false, err): the caller fails closed rather than serve a pair it
// could not check.
func SigningHalvesAgree(cert *schema.Cert) (bool, error) {
	if cert == nil || cert.Certificate == "" || cert.PrivateKey == "" {
		return true, nil
	}
	if !isMLDSACert(cert) {
		return false, errors.New("certkey: cert is not an " + algMLDSA65 + " signing cert")
	}
	published, err := parseMLDSAPublicKey(cert.Certificate)
	if err != nil {
		return false, err
	}
	sk, err := parseMLDSAPrivateKey(cert.PrivateKey)
	if err != nil {
		return false, err
	}
	return bytes.Equal(published.Bytes(), sk.PublicKey().Bytes()), nil
}
