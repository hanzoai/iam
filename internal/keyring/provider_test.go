// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package keyring

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"
)

type stubProvider struct {
	sk   *SigningKey
	pubs []PublicKey
	err  error
}

func (s *stubProvider) ActiveSigner(_ context.Context, kid string) (*SigningKey, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.sk == nil || (kid != "" && s.sk.Kid != kid) {
		return nil, ErrNoKey
	}
	return s.sk, nil
}

func (s *stubProvider) PublicKeys(_ context.Context) ([]PublicKey, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.pubs, nil
}

type stubDerivingProvider struct {
	stubProvider
	derive func(ctx context.Context, domain string) ([]byte, error)
}

func (s *stubDerivingProvider) DeriveKey(ctx context.Context, domain string) ([]byte, error) {
	return s.derive(ctx, domain)
}

// opaqueSigner wraps a crypto.Signer without exposing the concrete private key
// type, mirroring an external KMS / HSM signer.
type opaqueSigner struct {
	pub  crypto.PublicKey
	sign func(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error)
}

func (o opaqueSigner) Public() crypto.PublicKey { return o.pub }
func (o opaqueSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.sign(r, msg, opts)
}

func TestUseKeyProvider_LifecycleAndGeneration(t *testing.T) {
	UseKeyProvider(nil)
	t.Cleanup(func() { UseKeyProvider(nil) })

	if HasKeyProvider() || Provider() != nil {
		t.Fatal("expected nil KeyProvider initially")
	}
	gen0 := ProviderGeneration()

	p := &stubProvider{}
	UseKeyProvider(p)
	if !HasKeyProvider() || Provider() != p {
		t.Fatal("UseKeyProvider did not install provider")
	}
	gen1 := ProviderGeneration()
	if gen1 <= gen0 {
		t.Fatalf("ProviderGeneration did not advance: %d -> %d", gen0, gen1)
	}

	UseKeyProvider(nil)
	if HasKeyProvider() || Provider() != nil {
		t.Fatal("UseKeyProvider(nil) did not clear provider")
	}
	if gen2 := ProviderGeneration(); gen2 <= gen1 {
		t.Fatalf("ProviderGeneration did not advance on clear: %d -> %d", gen1, gen2)
	}
}

func TestDerivePlatformKey_DeterministicAndDomainSeparated(t *testing.T) {
	ctx := context.Background()
	UseKeyProvider(nil)
	t.Cleanup(func() { UseKeyProvider(nil) })

	if _, err := DerivePlatformKey(ctx, "iam.session.cookie.v1"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("without provider: err = %v, want ErrNoKey", err)
	}

	t.Run("mldsa private key", func(t *testing.T) {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		UseKeyProvider(&stubProvider{sk: &SigningKey{Kid: "cert-pq", Signer: sk}})
		t.Cleanup(func() { UseKeyProvider(nil) })

		k1, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("first derive: %v", err)
		}
		k2, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("second derive: %v", err)
		}
		if len(k1) != 32 || !bytes.Equal(k1, k2) {
			t.Fatalf("derived keys not deterministic 32-byte values: len=%d equal=%v", len(k1), bytes.Equal(k1, k2))
		}
		other, err := DerivePlatformKey(ctx, "iam.otp.code.v1")
		if err != nil {
			t.Fatalf("other domain derive: %v", err)
		}
		if bytes.Equal(k1, other) {
			t.Fatal("different domains derived identical keys")
		}
	})

	t.Run("opaque kms crypto.Signer", func(t *testing.T) {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		opaque := opaqueSigner{
			pub: sk.PublicKey(),
			sign: func(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
				if opts != nil && opts.HashFunc() != crypto.Hash(0) {
					return nil, errors.New("unexpected hash opt for ML-DSA")
				}
				return sk.SignDeterministic(msg, nil)
			},
		}
		UseKeyProvider(&stubProvider{sk: &SigningKey{Kid: "cert-kms", Signer: opaque}})
		t.Cleanup(func() { UseKeyProvider(nil) })

		k1, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("opaque derive: %v", err)
		}
		k2, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("opaque derive 2: %v", err)
		}
		if len(k1) != 32 || !bytes.Equal(k1, k2) {
			t.Fatal("opaque signer derivation was not deterministic")
		}
	})

	t.Run("rsa private key", func(t *testing.T) {
		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		UseKeyProvider(&stubProvider{sk: &SigningKey{Kid: "cert-rsa", Alg: "RS256", Signer: rk}})
		t.Cleanup(func() { UseKeyProvider(nil) })

		k1, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("rsa derive: %v", err)
		}
		k2, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("rsa derive 2: %v", err)
		}
		if len(k1) != 32 || !bytes.Equal(k1, k2) {
			t.Fatal("rsa derivation was not deterministic")
		}
	})

	t.Run("optional DeriveKey override", func(t *testing.T) {
		want := bytes.Repeat([]byte{0x42}, 32)
		UseKeyProvider(&stubDerivingProvider{
			derive: func(_ context.Context, domain string) ([]byte, error) {
				if domain != "iam.session.cookie.v1" {
					t.Fatalf("unexpected domain %q", domain)
				}
				return want, nil
			},
		})
		t.Cleanup(func() { UseKeyProvider(nil) })

		got, err := DerivePlatformKey(ctx, "iam.session.cookie.v1")
		if err != nil {
			t.Fatalf("custom derive: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("custom DeriveKey result was not returned")
		}
	})
}
