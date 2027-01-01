// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"unsafe"

	"github.com/golang-jwt/jwt/v5"
	"lux.network/crypto/pq/mldsa/mldsa65"

	"hanzo.ai/iam/pkg/schema"
)

// ML-DSA-65 (FIPS 204, NIST security level 3) is the canonical post-quantum
// JWT signing method and the default across IAM for both signing and
// verification. Go 1.27 stdlib crypto/mldsa is used natively for key
// generation, deterministic signing, and verification; pre-existing 4032-byte
// expanded private keys from legacy vault mounts are also accepted on read.
// Legacy RSA interop (RS256/RS512) remains behind explicit opt-in
// (schema.Cert.LegacyInterop and CryptoPolicy.AllowLegacyClassicalCrypto).
// Classical NIST ECDSA (ES256/ES384/ES512/P-256) is disabled for IAM certs.

// algMLDSA65 is the JOSE `alg` value for ML-DSA-65 — the identifier carried in
// the JWT header and advertised in discovery + JWKS.
const algMLDSA65 = schema.AlgMLDSA65

// signingMethodMLDSA65 implements jwt.SigningMethod for ML-DSA-65.
type signingMethodMLDSA65 struct{}

// SigningMethodMLDSA65 is the shared, stateless ML-DSA-65 signing method.
var SigningMethodMLDSA65 jwt.SigningMethod = signingMethodMLDSA65{}

func init() {
	jwt.RegisterSigningMethod(algMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
}

// Alg returns the JOSE algorithm identifier.
func (signingMethodMLDSA65) Alg() string { return algMLDSA65 }

// Sign produces a deterministic ML-DSA-65 signature over the JWS signing input.
func (signingMethodMLDSA65) Sign(signingString string, key any) ([]byte, error) {
	msg := unsafe.Slice(unsafe.StringData(signingString), len(signingString))
	switch sk := key.(type) {
	case *mldsa.PrivateKey:
		if sk == nil || sk.PublicKey().Parameters() != mldsa.MLDSA65() {
			return nil, jwt.ErrInvalidKeyType
		}
		return sk.SignDeterministic(msg, nil)
	case *mldsa65.PrivateKey:
		if sk == nil {
			return nil, jwt.ErrInvalidKeyType
		}
		return mldsa65.Sign(sk, msg, nil, false)
	case crypto.Signer:
		if sk == nil {
			return nil, jwt.ErrInvalidKeyType
		}
		switch pub := sk.Public().(type) {
		case *mldsa.PublicKey:
			if pub == nil || pub.Parameters() != mldsa.MLDSA65() {
				return nil, jwt.ErrInvalidKeyType
			}
		case *mldsa65.PublicKey:
			if pub == nil {
				return nil, jwt.ErrInvalidKeyType
			}
		default:
			return nil, jwt.ErrInvalidKeyType
		}
		return sk.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		return nil, jwt.ErrInvalidKeyType
	}
}

// Verify checks an ML-DSA-65 signature using Go 1.27 stdlib crypto/mldsa; a
// mismatch is a signature error, never a key/type panic.
func (signingMethodMLDSA65) Verify(signingString string, sig []byte, key any) error {
	var pk *mldsa.PublicKey
	switch k := key.(type) {
	case *mldsa.PublicKey:
		if k == nil || k.Parameters() != mldsa.MLDSA65() {
			return jwt.ErrInvalidKeyType
		}
		pk = k
	case *mldsa65.PublicKey:
		if k == nil {
			return jwt.ErrInvalidKeyType
		}
		converted, err := mldsa.NewPublicKey(mldsa.MLDSA65(), k.Bytes())
		if err != nil {
			return jwt.ErrInvalidKeyType
		}
		pk = converted
	default:
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	msg := unsafe.Slice(unsafe.StringData(signingString), len(signingString))
	if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// isMLDSACert reports whether a Cert is an ML-DSA-65 signing cert.
func isMLDSACert(cert *schema.Cert) bool {
	if cert == nil {
		return false
	}
	a := strings.ToUpper(strings.ReplaceAll(cert.CryptoAlgorithm, "-", ""))
	return a == "MLDSA65"
}

// parseMLDSA65PrivateKey decodes an ML-DSA-65 private key from a Cert's stored
// material: a PEM envelope ("MLDSA65 PRIVATE KEY") or bare base64 of either a
// Go 1.27 32-byte FIPS 204 seed or a 4032-byte expanded secret key.
func parseMLDSA65PrivateKey(material string) (crypto.Signer, error) {
	raw, err := decodeKeyMaterial(material)
	if err != nil {
		return nil, err
	}
	if len(raw) == mldsa.PrivateKeySize {
		return mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	}
	sk := new(mldsa65.PrivateKey)
	if err := sk.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	return sk, nil
}

// parseMLDSA65PublicKey decodes an ML-DSA-65 public key from stored material
// into a Go 1.27 stdlib *mldsa.PublicKey.
func parseMLDSA65PublicKey(material string) (*mldsa.PublicKey, error) {
	raw, err := decodeKeyMaterial(material)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
}

// mldsa65PublicFromSigner extracts a Go 1.27 *mldsa.PublicKey from either a
// Go 1.27 *mldsa.PrivateKey or a legacy 4032-byte *mldsa65.PrivateKey.
func mldsa65PublicFromSigner(signer crypto.Signer) (*mldsa.PublicKey, error) {
	if signer == nil {
		return nil, errors.New("mldsa: nil signer")
	}
	switch sk := signer.(type) {
	case *mldsa.PrivateKey:
		return sk.PublicKey(), nil
	case *mldsa65.PrivateKey:
		pub, ok := sk.Public().(*mldsa65.PublicKey)
		if !ok {
			return nil, errors.New("mldsa: derived public key has the wrong type")
		}
		return mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes())
	default:
		switch pub := signer.Public().(type) {
		case *mldsa.PublicKey:
			if pub == nil || pub.Parameters() != mldsa.MLDSA65() {
				return nil, errors.New("mldsa: signer public key is not ML-DSA-65")
			}
			return pub, nil
		case *mldsa65.PublicKey:
			if pub == nil {
				return nil, errors.New("mldsa: nil ML-DSA-65 public key")
			}
			return mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Bytes())
		default:
			return nil, errors.New("mldsa: unsupported signer type")
		}
	}
}

// mldsa65PublicFromCert returns the ML-DSA-65 public key for a cert, from its
// published Certificate material when present, else derived from the private key
// (dev certs that store only the key). It never returns private material.
func mldsa65PublicFromCert(cert *schema.Cert) (*mldsa.PublicKey, error) {
	if cert.Certificate != "" {
		if pk, err := parseMLDSA65PublicKey(cert.Certificate); err == nil {
			return pk, nil
		}
	}
	sk, err := parseMLDSA65PrivateKey(cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	return mldsa65PublicFromSigner(sk)
}

// decodeKeyMaterial extracts raw key bytes from a PEM envelope or bare base64
// (standard or url encoding), the two shapes a Cert row stores raw keys in.
func decodeKeyMaterial(material string) ([]byte, error) {
	material = strings.TrimSpace(material)
	if material == "" {
		return nil, errors.New("mldsa: empty key material")
	}
	if block, _ := pem.Decode([]byte(material)); block != nil {
		return block.Bytes, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(material); err == nil {
		return raw, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(material)
	if err != nil {
		return nil, errors.New("mldsa: key material is neither PEM nor base64")
	}
	return raw, nil
}
