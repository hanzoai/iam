// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server

import (
	"context"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
)

// SigningKey is an active platform signing key supplied by a KeyProvider
// (typically embedded KMS) without SQL schema.Cert rows or $IAM_SIGNING_KEYS
// disk files.
type SigningKey = keyring.SigningKey

// PublicKey is the public verification half of a platform signing key for JWKS
// publication and offline token verification.
type PublicKey = keyring.PublicKey

// KeyProvider supplies platform JWT signing keys and the corresponding public
// key set from an external custody root (such as embedded KMS), eliminating
// SQL schema.Cert and $IAM_SIGNING_KEYS dependencies for the
// MPC -> KMS -> IAM -> ZT boot chain.
type KeyProvider = keyring.KeyProvider

// UseKeyProvider installs the host's platform KeyProvider. Call at boot before
// serving. Passing nil reverts to the standalone SQL schema.Cert +
// $IAM_SIGNING_KEYS mount path.
func UseKeyProvider(p KeyProvider) { keyring.UseKeyProvider(p) }

// Signer mints signed OAuth/OIDC JWTs under one fixed (kid, alg, crypto.Signer).
type Signer = oidc.Signer

// Identity is the caller-resolved principal claims turned into a signed JWT.
type Identity = oidc.Identity

// Claims is the IAM JWT claim set.
type Claims = oidc.Claims

// NewSigner builds a Signer directly from an injected SigningKey, without a
// SQL schema.Cert row or open DB.
func NewSigner(sk *SigningKey, issuer string) (*Signer, error) {
	return oidc.NewSignerFromKey(sk, nil, issuer)
}

// ActiveSigner resolves the active platform Signer for kid (or the default
// active platform signing key when kid is empty) from the installed KeyProvider.
// Performs zero SQL queries; fails closed with ErrNoKey when no KeyProvider is
// installed.
func ActiveSigner(ctx context.Context, kid, issuer string) (*Signer, error) {
	p := keyring.Provider()
	if p == nil {
		return nil, ErrNoKey
	}
	sk, err := p.ActiveSigner(ctx, kid)
	if err != nil {
		return nil, err
	}
	return oidc.NewSignerFromKey(sk, nil, issuer)
}
