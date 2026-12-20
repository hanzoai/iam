// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package certs

import (
	"context"
	"errors"
	"sync"
	"testing"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/pkg/schema"
)

type vaultMem struct {
	mu   sync.Mutex
	m    map[[2]string]string
	fail error
}

func (v *vaultMem) Put(_ context.Context, o, n, p string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail != nil {
		return v.fail
	}
	if _, ok := v.m[[2]string{o, n}]; ok {
		return keyring.ErrExists
	}
	v.m[[2]string{o, n}] = p
	return nil
}
func (v *vaultMem) Get(context.Context, string, string) (string, error) {
	return "", errors.New("a platform key is never read back through the vault")
}
func (v *vaultMem) Delete(_ context.Context, o, n string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.m, [2]string{o, n})
	return nil
}

func useVault(t *testing.T) *vaultMem {
	t.Helper()
	v := &vaultMem{m: map[[2]string]string{}}
	keyring.UseVault(v)
	t.Cleanup(func() { keyring.UseVault(nil) })
	return v
}

func platformCert(name string) *schema.Cert {
	return &schema.Cert{Owner: "admin", Name: name, Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65}
}

// IAM makes a platform cert's key when the request brings none and the host holds a vault: the
// private half goes to the vault and nowhere else, the public half is the row's pin and is the
// public half of the private one.
func TestCreateMakesAPlatformKeyThroughTheVault(t *testing.T) {
	h := handler(t)
	v := useVault(t)
	ctx := context.Background()
	const name = "cert-karma-pq"

	got, err := h.Create(ctx, platformCert(name))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	priv := v.m[[2]string{"admin", name}]
	if priv == "" {
		t.Fatal("the vault holds no key")
	}
	if got.Certificate == "" || got.PrivateKey != "" {
		t.Fatalf("pin %q, private %q", got.Certificate, got.PrivateKey)
	}
	pair := schema.Cert{Owner: "admin", Name: name, Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65, Certificate: got.Certificate, PrivateKey: priv}
	if agree, err := oidc.SigningHalvesAgree(&pair); err != nil || !agree {
		t.Fatalf("the pinned key is not the stored one: %v %v", agree, err)
	}
	if row := raw(t, h, "admin", name); row.Certificate != got.Certificate {
		t.Fatal("the row does not hold the pin")
	}
	if _, err := h.Create(ctx, platformCert(name)); status(t, err) != 409 {
		t.Fatalf("a second create over the name: %v", err)
	}
}

// A key supplied, a key already mounted, a TLS cert, no vault and a refusing vault each leave
// the registration as it was or refuse it; none generates a key beside another.
func TestCreateGeneratesOnlyWhereNothingElseHoldsTheKey(t *testing.T) {
	ctx := context.Background()

	t.Run("no vault: registered, no key", func(t *testing.T) {
		h := handler(t)
		got, err := h.Create(ctx, platformCert("cert-lux-pq"))
		if err != nil || got.Certificate != "" {
			t.Fatalf("%v %q", err, got.Certificate)
		}
	})
	t.Run("a key is mounted", func(t *testing.T) {
		h := handler(t)
		v := useVault(t)
		keyring.Set("cert-zoo-pq", `{"kty":"AKP"}`)
		t.Cleanup(func() { keyring.Forget("cert-zoo-pq") })
		got, err := h.Create(ctx, platformCert("cert-zoo-pq"))
		if err != nil || got.Certificate != "" || len(v.m) != 0 {
			t.Fatalf("%v pin %q vault %d", err, got.Certificate, len(v.m))
		}
	})
	t.Run("a TLS cert", func(t *testing.T) {
		h := handler(t)
		v := useVault(t)
		got, err := h.Create(ctx, &schema.Cert{Owner: "admin", Name: "tls-domain", Type: "SSL", CryptoAlgorithm: "RSA"})
		if err != nil || got.Certificate != "" || len(v.m) != 0 {
			t.Fatalf("%v pin %q vault %d", err, got.Certificate, len(v.m))
		}
	})
	t.Run("the vault refuses", func(t *testing.T) {
		h := handler(t)
		v := useVault(t)
		v.fail = errors.New("kms is down")
		if _, err := h.Create(ctx, platformCert("cert-pars-pq")); status(t, err) != 502 {
			t.Fatalf("refused vault: %v", err)
		}
		if _, err := orm.Get[schema.Cert](h.db, key("admin", "cert-pars-pq")); !errors.Is(err, orm.ErrNotFound) {
			t.Fatalf("a row was left behind for a key that was not stored: %v", err)
		}
	})
}
