// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package keyring

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"sync"
	"sync/atomic"
)

// SigningKey is an active platform signing key supplied by a KeyProvider
// (typically embedded KMS) without storing key rows in SQL or mounting PEM
// files in $IAM_SIGNING_KEYS.
type SigningKey struct {
	// Kid is the JOSE key ID carried in the JWT header and published in JWKS.
	Kid string
	// Alg is the JOSE signing algorithm ("MLDSA65", or legacy "RS256"/"RS512").
	// When empty, IAM infers the canonical algorithm from Signer.Public().
	Alg string
	// Signer produces JWT signatures in-process or via KMS/MPC custody without
	// exposing raw private key material to IAM.
	Signer crypto.Signer
}

// PublicKey is the public verification half of a platform signing key, used to
// publish the JWKS document and verify tokens offline without SQL.
type PublicKey struct {
	// Kid is the JOSE key ID (unique within the platform JWKS).
	Kid string
	// Alg is the JOSE signing algorithm ("MLDSA65", or legacy "RS256"/"RS512").
	// When empty, IAM infers it from Key.
	Alg string
	// Key is the public verification key (*mldsa.PublicKey, *mldsa65.PublicKey,
	// or legacy *rsa.PublicKey).
	Key crypto.PublicKey
	// X5C is the optional base64-encoded DER certificate chain for legacy RSA JWKs.
	X5C []string
}

// KeyProvider supplies platform JWT signing keys and the corresponding public
// key set from an external custody root (such as embedded KMS), eliminating
// SQL schema.Cert and $IAM_SIGNING_KEYS dependencies for the
// MPC -> KMS -> IAM -> ZT boot chain.
//
// Implementations MUST NOT return unpublished delegation keys from either
// method; delegation keys remain isolated from the public JWKS.
type KeyProvider interface {
	// ActiveSigner returns the signing key for kid, or the active default
	// platform signing key when kid is empty. Returns ErrNoKey when kid is
	// unknown to this provider.
	ActiveSigner(ctx context.Context, kid string) (*SigningKey, error)
	// PublicKeys returns every active platform verification key to publish in
	// the JWKS and trust during token verification.
	PublicKeys(ctx context.Context) ([]PublicKey, error)
}

var (
	providerMu  sync.RWMutex
	provider    KeyProvider
	providerGen atomic.Uint64
)

// UseKeyProvider installs the host's platform KeyProvider. Call at boot before
// serving. Passing nil removes it and reverts to the standalone SQL schema.Cert
// + $IAM_SIGNING_KEYS path.
func UseKeyProvider(p KeyProvider) {
	providerMu.Lock()
	provider = p
	providerMu.Unlock()
	providerGen.Add(1)
}

// Provider returns the installed platform KeyProvider, or nil when running
// standalone without KMS injection.
func Provider() KeyProvider {
	providerMu.RLock()
	p := provider
	providerMu.RUnlock()
	return p
}

// HasKeyProvider reports whether a platform KeyProvider is installed.
func HasKeyProvider() bool { return Provider() != nil }

// ProviderGeneration returns a monotonic counter bumped whenever UseKeyProvider
// installs or clears a provider, so cached JWKS documents invalidate immediately.
func ProviderGeneration() uint64 { return providerGen.Load() }

// DerivePlatformKey derives a deterministic, domain-separated 32-byte symmetric
// key (for session cookies, OTP digests, and sign-out chains) from the installed
// KeyProvider without requiring a SQL schema.Cert row or $IAM_SIGNING_KEYS file.
// Returns ErrNoKey when no KeyProvider is installed.
func DerivePlatformKey(ctx context.Context, domain string) ([]byte, error) {
	p := Provider()
	if p == nil {
		return nil, ErrNoKey
	}
	if d, ok := p.(interface {
		DeriveKey(ctx context.Context, domain string) ([]byte, error)
	}); ok {
		return d.DeriveKey(ctx, domain)
	}
	sk, err := p.ActiveSigner(ctx, "")
	if err != nil {
		return nil, err
	}
	if sk == nil || sk.Signer == nil {
		return nil, ErrNoKey
	}
	msg := []byte(domain)
	var sig []byte
	switch k := sk.Signer.(type) {
	case *mldsa.PrivateKey:
		sig, err = k.SignDeterministic(msg, nil)
	case *rsa.PrivateKey:
		h := sha256.Sum256(msg)
		sig, err = rsa.SignPKCS1v15(nil, k, crypto.SHA256, h[:])
	default:
		if _, isRSA := sk.Signer.Public().(*rsa.PublicKey); isRSA {
			h := sha256.Sum256(msg)
			sig, err = sk.Signer.Sign(nil, h[:], crypto.SHA256)
		} else {
			sig, err = sk.Signer.Sign(nil, msg, crypto.Hash(0))
		}
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sig)
	return sum[:], nil
}
