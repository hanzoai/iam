// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"lux.network/crypto/pq/mldsa/mldsa65"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

type cachedPubKey struct {
	pub crypto.PublicKey
	alg string
	x5c []string
}

type pubCertCacheKey struct {
	alg  string
	cert string
}

type privDigestCacheKey struct {
	alg    string
	digest [32]byte
}

const maxCachedPubKeys = 256

var (
	pubKeyCacheMu    sync.RWMutex
	pubKeyByCert     = make(map[pubCertCacheKey]cachedPubKey, 16)
	pubKeyByPrivHash = make(map[privDigestCacheKey]cachedPubKey, 16)
)

func sha256String(s string) [32]byte {
	if len(s) == 0 {
		return sha256.Sum256(nil)
	}
	return sha256.Sum256(unsafe.Slice(unsafe.StringData(s), len(s)))
}

// certkey resolves the PUBLIC half of a signing Cert and encodes it as a JWK.
// It is the one place cert → public-key happens, shared by the JWKS endpoint
// (which publishes the key so relying parties can verify) and token
// verification (which checks a bearer against it). The public key is read from
// the Cert's published x509 certificate when present, else derived from the key
// pair; private material never crosses this boundary.

// certPublicKey returns a Cert's public key, its JOSE alg, and (for x509 certs)
// the base64 DER chain for the JWK `x5c`. An ML-DSA cert yields a raw ML-DSA
// public key and no chain. Parsed public keys are cached by content (never
// storing private key plaintext in cache keys) so verification avoids repeated
// PEM/base64/FIPS-204 key expansion on every request.
func certPublicKey(cert *schema.Cert) (pub crypto.PublicKey, alg string, x5c []string, err error) {
	if cert == nil {
		return nil, "", nil, errors.New("jwks: nil cert")
	}
	if cert.Certificate != "" {
		k := pubCertCacheKey{alg: cert.CryptoAlgorithm, cert: cert.Certificate}
		pubKeyCacheMu.RLock()
		e, ok := pubKeyByCert[k]
		pubKeyCacheMu.RUnlock()
		if ok {
			if len(e.x5c) > 0 {
				return e.pub, e.alg, slices.Clone(e.x5c), nil
			}
			return e.pub, e.alg, nil, nil
		}
	} else if cert.PrivateKey != "" {
		k := privDigestCacheKey{alg: cert.CryptoAlgorithm, digest: sha256String(cert.PrivateKey)}
		pubKeyCacheMu.RLock()
		e, ok := pubKeyByPrivHash[k]
		pubKeyCacheMu.RUnlock()
		if ok {
			if len(e.x5c) > 0 {
				return e.pub, e.alg, slices.Clone(e.x5c), nil
			}
			return e.pub, e.alg, nil, nil
		}
	}

	pub, alg, x5c, fromCert, err := parseCertPublicKey(cert)
	if err != nil {
		return nil, "", nil, err
	}

	entry := cachedPubKey{pub: pub, alg: alg, x5c: slices.Clone(x5c)}
	if fromCert && cert.Certificate != "" {
		k := pubCertCacheKey{alg: cert.CryptoAlgorithm, cert: cert.Certificate}
		pubKeyCacheMu.Lock()
		if len(pubKeyByCert) >= maxCachedPubKeys {
			clear(pubKeyByCert)
		}
		pubKeyByCert[k] = entry
		pubKeyCacheMu.Unlock()
	} else if cert.Certificate == "" && cert.PrivateKey != "" {
		k := privDigestCacheKey{alg: cert.CryptoAlgorithm, digest: sha256String(cert.PrivateKey)}
		pubKeyCacheMu.Lock()
		if len(pubKeyByPrivHash) >= maxCachedPubKeys {
			clear(pubKeyByPrivHash)
		}
		pubKeyByPrivHash[k] = entry
		pubKeyCacheMu.Unlock()
	}
	return pub, alg, x5c, nil
}

func parseCertPublicKey(cert *schema.Cert) (pub crypto.PublicKey, alg string, x5c []string, fromCert bool, err error) {
	if isMLDSACert(cert) {
		if cert.Certificate != "" {
			if pk, perr := parseMLDSA65PublicKey(cert.Certificate); perr == nil {
				return pk, algMLDSA65, nil, true, nil
			}
		}
		sk, perr := parseMLDSA65PrivateKey(cert.PrivateKey)
		if perr != nil {
			return nil, "", nil, false, perr
		}
		pk, perr := mldsa65PublicFromSigner(sk)
		if perr != nil {
			return nil, "", nil, false, perr
		}
		return pk, algMLDSA65, nil, false, nil
	}
	if cert.Certificate != "" {
		block, _ := pem.Decode([]byte(cert.Certificate))
		if block != nil {
			x509Cert, perr := x509.ParseCertificate(block.Bytes)
			if perr != nil {
				return nil, "", nil, false, perr
			}
			a, perr := classicalAlg(x509Cert.PublicKey, cert.CryptoAlgorithm)
			if perr != nil {
				return nil, "", nil, false, perr
			}
			return x509Cert.PublicKey, a, []string{base64.StdEncoding.EncodeToString(x509Cert.Raw)}, true, nil
		}
	}
	// Dev/test cert that stores only the private key: derive the public half.
	signer, err := parsePrivateKeyPEM(cert.PrivateKey)
	if err != nil {
		return nil, "", nil, false, err
	}
	a, err := classicalAlg(signer.Public(), cert.CryptoAlgorithm)
	if err != nil {
		return nil, "", nil, false, err
	}
	return signer.Public(), a, nil, false, nil
}

// certToJWK encodes a Cert's public key as a JWK map: {kty, alg, use:"sig", kid,
// key params, x5c?}. kid is the Cert name (what token headers carry), matching
// the live hanzo.id JWKS.
func certToJWK(cert *schema.Cert) (map[string]any, error) {
	pub, alg, x5c, err := certPublicKey(cert)
	if err != nil {
		return nil, err
	}
	return publicKeyToJWK(cert.Name, alg, pub, x5c)
}

// publicKeyToJWK encodes one public verification key into the canonical JOSE JWK
// wire format shared by SQL-backed certs and KeyProvider-backed KMS keys.
func publicKeyToJWK(kid, alg string, pub crypto.PublicKey, x5c []string) (map[string]any, error) {
	if kid == "" || pub == nil {
		return nil, errors.New("jwks: missing kid or public key")
	}
	declared := schema.NormalizeCryptoAlgorithm(alg)
	var (
		jwk      map[string]any
		resolved string
	)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil {
			return nil, errors.New("jwks: nil RSA public key")
		}
		a, err := classicalAlg(k, declared)
		if err != nil {
			return nil, err
		}
		jwk = rsaJWK(k)
		resolved = a
	case *mldsa.PublicKey:
		if k == nil || k.Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("jwks: unsupported ML-DSA parameter set")
		}
		if declared != "" && declared != algMLDSA65 {
			return nil, errors.New("jwks: alg does not match ML-DSA-65 public key")
		}
		jwk = map[string]any{"kty": "MLDSA", "x": base64.RawURLEncoding.EncodeToString(k.Bytes())}
		resolved = algMLDSA65
	case *mldsa65.PublicKey:
		if k == nil {
			return nil, errors.New("jwks: nil ML-DSA-65 public key")
		}
		if declared != "" && declared != algMLDSA65 {
			return nil, errors.New("jwks: alg does not match ML-DSA-65 public key")
		}
		jwk = map[string]any{"kty": "MLDSA", "x": base64.RawURLEncoding.EncodeToString(k.Bytes())}
		resolved = algMLDSA65
	default:
		return nil, errors.New("jwks: unsupported public key type")
	}
	jwk["use"] = "sig"
	jwk["kid"] = kid
	jwk["alg"] = resolved
	if len(x5c) > 0 {
		jwk["x5c"] = slices.Clone(x5c)
	}
	return jwk, nil
}

// providerPublicKeyToJWK encodes a KeyProvider public key as a JWK map, enforcing
// the active CryptoPolicy (Pure-PQ MLDSA65 by default; legacy RSA only when
// CryptoPolicy.AllowLegacyClassicalCrypto is enabled).
func providerPublicKeyToJWK(pk keyring.PublicKey) (map[string]any, error) {
	if pk.Kid == "" || pk.Key == nil {
		return nil, errors.New("jwks: empty provider public key")
	}
	switch pk.Key.(type) {
	case *mldsa.PublicKey, *mldsa65.PublicKey:
	case *rsa.PublicKey:
		if !LegacyClassicalCryptoAllowed() {
			return nil, ErrLegacyClassicalDisabled
		}
	default:
		return nil, errors.New("jwks: unsupported provider public key type")
	}
	return publicKeyToJWK(pk.Kid, pk.Alg, pk.Key, pk.X5C)
}

// PublishesPublicKey reports whether pk will be published in the JWKS under the
// active CryptoPolicy.
func PublishesPublicKey(pk keyring.PublicKey) bool {
	_, err := providerPublicKeyToJWK(pk)
	return err == nil
}

// PublicKeysAgree reports whether two public verification keys represent the
// same cryptographic key, including cross-representation equality between Go
// stdlib *mldsa.PublicKey and CIRCL *mldsa65.PublicKey.
func PublicKeysAgree(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	if ab, aok := mldsa65PublicBytes(a); aok {
		bb, bok := mldsa65PublicBytes(b)
		return bok && bytes.Equal(ab, bb)
	}
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	return eq.Equal(b)
}

func mldsa65PublicBytes(k crypto.PublicKey) ([]byte, bool) {
	switch pub := k.(type) {
	case *mldsa.PublicKey:
		if pub == nil || pub.Parameters() != mldsa.MLDSA65() {
			return nil, false
		}
		return pub.Bytes(), true
	case *mldsa65.PublicKey:
		if pub == nil {
			return nil, false
		}
		return pub.Bytes(), true
	default:
		return nil, false
	}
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
