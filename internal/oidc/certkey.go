// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"

	"hanzo.ai/iam/pkg/schema"
)

// certkey resolves the PUBLIC half of a signing Cert and encodes it as a JWK.
// It is the one place cert → public-key happens, shared by the JWKS endpoint
// (which publishes the key so relying parties can verify) and token
// verification (which checks a bearer against it). The public key is read from
// the Cert's published x509 certificate when present, else derived from the key
// pair; private material never crosses this boundary.

// certPublicKey returns a Cert's public key, its JOSE alg, and (for x509 certs)
// the base64 DER chain for the JWK `x5c`. An ML-DSA cert yields a raw ML-DSA
// public key and no chain.
func certPublicKey(cert *schema.Cert) (pub crypto.PublicKey, alg string, x5c []string, err error) {
	if cert == nil {
		return nil, "", nil, errors.New("jwks: nil cert")
	}
	if isMLDSACert(cert) {
		pk, err := mldsa65PublicFromCert(cert)
		if err != nil {
			return nil, "", nil, err
		}
		return pk, algMLDSA65, nil, nil
	}
	if cert.Certificate != "" {
		block, _ := pem.Decode([]byte(cert.Certificate))
		if block != nil {
			x509Cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, "", nil, err
			}
			a, err := classicalAlg(x509Cert.PublicKey, cert.CryptoAlgorithm)
			if err != nil {
				return nil, "", nil, err
			}
			return x509Cert.PublicKey, a, []string{base64.StdEncoding.EncodeToString(x509Cert.Raw)}, nil
		}
	}
	// Dev/test cert that stores only the private key: derive the public half.
	signer, err := parsePrivateKeyPEM(cert.PrivateKey)
	if err != nil {
		return nil, "", nil, err
	}
	a, err := classicalAlg(signer.Public(), cert.CryptoAlgorithm)
	if err != nil {
		return nil, "", nil, err
	}
	return signer.Public(), a, nil, nil
}

// certToJWK encodes a Cert's public key as a JWK map: {kty, alg, use:"sig", kid,
// key params, x5c?}. kid is the Cert name (what token headers carry), matching
// the live hanzo.id JWKS.
func certToJWK(cert *schema.Cert) (map[string]any, error) {
	pub, alg, x5c, err := certPublicKey(cert)
	if err != nil {
		return nil, err
	}
	var jwk map[string]any
	switch k := pub.(type) {
	case *rsa.PublicKey:
		jwk = rsaJWK(k)
	case *mldsa.PublicKey:
		jwk = map[string]any{"kty": "MLDSA", "x": base64.RawURLEncoding.EncodeToString(k.Bytes())}
	default:
		return nil, errors.New("jwks: unsupported public key type")
	}
	jwk["use"] = "sig"
	jwk["kid"] = cert.Name
	jwk["alg"] = alg
	if len(x5c) > 0 {
		jwk["x5c"] = x5c
	}
	return jwk, nil
}

// rsaJWK encodes an RSA public key's modulus and exponent (RFC 7518 §6.3).
func rsaJWK(k *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
	}
}

// classicalAlg maps a legacy classical public key (and the Cert's declared
// algorithm, when it agrees with the key family) to a JOSE alg. Only legacy
// RSA interop (RS256 default, RS512 when pinned) is supported; NIST ECDSA is
// disabled.
func classicalAlg(pub crypto.PublicKey, declared string) (string, error) {
	switch pub.(type) {
	case *rsa.PublicKey:
		if strings.EqualFold(declared, "RS512") {
			return "RS512", nil
		}
		return "RS256", nil
	default:
		return "", errors.New("jwks: unsupported public key type")
	}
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
	if isMLDSACert(cert) {
		published, err := parseMLDSA65PublicKey(cert.Certificate)
		if err != nil {
			return false, err
		}
		sk, err := parseMLDSA65PrivateKey(cert.PrivateKey)
		if err != nil {
			return false, err
		}
		signing, err := mldsa65PublicFromSigner(sk)
		if err != nil {
			return false, err
		}
		return bytes.Equal(published.Bytes(), signing.Bytes()), nil
	}
	block, _ := pem.Decode([]byte(cert.Certificate))
	if block == nil {
		return false, errors.New("certkey: published certificate is not valid PEM")
	}
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, err
	}
	signer, err := parsePrivateKeyPEM(cert.PrivateKey)
	if err != nil {
		return false, err
	}
	published, ok := x509Cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false, errors.New("certkey: published public key is not comparable")
	}
	return published.Equal(signer.Public()), nil
}
