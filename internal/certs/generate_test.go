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
	puts int
}

func (v *vaultMem) Put(_ context.Context, o, n, p string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.puts++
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
// private half goes to the vault and nowhere else, the public half is answered (it is the public
// half of the private one) and is NOT stored. A row that carried it before any pod held the key
// would be a kid every pod is required to sign under, and a pod that restarted before the key
// reached it would refuse to start; the row publishes once a pod holds the key.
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
		t.Fatalf("answered public %q, private %q", got.Certificate, got.PrivateKey)
	}
	pair := schema.Cert{Owner: "admin", Name: name, Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65, Certificate: got.Certificate, PrivateKey: priv}
	if agree, err := oidc.SigningHalvesAgree(&pair); err != nil || !agree {
		t.Fatalf("the answered key is not the stored one: %v %v", agree, err)
	}

	row := raw(t, h, "admin", name)
	if row.Certificate != "" {
		t.Fatal("the row carries a public key before any pod holds the private one")
	}
	if oidc.Publishes(row) {
		t.Fatal("a row no pod can sign under is published: a pod that restarts now refuses to start")
	}

	// A pod that holds the key publishes it, and what it publishes is the key that was answered.
	keyring.Set(name, priv)
	t.Cleanup(func() { keyring.Forget(name) })
	held := raw(t, h, "admin", name)
	keyring.Fill(held)
	if !oidc.Publishes(held) {
		t.Fatal("a pod that holds the key does not publish it")
	}
	held.Certificate = got.Certificate
	if agree, err := oidc.SigningHalvesAgree(held); err != nil || !agree {
		t.Fatalf("the mounted key and the answered one differ: %v %v", agree, err)
	}

	if _, err := h.Create(ctx, platformCert(name)); status(t, err) != 409 {
		t.Fatalf("a second create over the name: %v", err)
	}
}

// Creates of one name that race make one key: the row is claimed before the vault is asked, so the
// losers never reach it and no create overwrites another's key.
func TestConcurrentCreatesMakeOneKey(t *testing.T) {
	h := handler(t)
	v := useVault(t)
	const name = "cert-hanzo-pq"
	const n = 8

	var wg sync.WaitGroup
	won := make(chan string, n)
	lost := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := h.Create(context.Background(), platformCert(name))
			if err != nil {
				lost <- status(t, err)
				return
			}
			won <- got.Certificate
		}()
	}
	wg.Wait()
	close(won)
	close(lost)

	var pubs []string
	for p := range won {
		pubs = append(pubs, p)
	}
	if len(pubs) != 1 {
		t.Fatalf("%d creates succeeded", len(pubs))
	}
	for code := range lost {
		if code != 409 {
			t.Fatalf("a losing create answered %d", code)
		}
	}
	if v.puts != 1 {
		t.Fatalf("the vault was written %d times", v.puts)
	}
	pair := schema.Cert{Owner: "admin", Name: name, Type: "jwk", CryptoAlgorithm: policy.AlgMLDSA65, Certificate: pubs[0], PrivateKey: v.m[[2]string{"admin", name}]}
	if agree, err := oidc.SigningHalvesAgree(&pair); err != nil || !agree {
		t.Fatalf("the winner's answer is not the stored key: %v %v", agree, err)
	}
}

// A key the vault already holds for the name (a create whose answer was lost) refuses the create
// and leaves no row behind to block the retry.
func TestCreateRefusedByAHeldKeyLeavesNoRow(t *testing.T) {
	h := handler(t)
	v := useVault(t)
	v.m[[2]string{"admin", "cert-adnexus-pq"}] = "held"
	if _, err := h.Create(context.Background(), platformCert("cert-adnexus-pq")); status(t, err) != 409 {
		t.Fatalf("a held key: %v", err)
	}
	if _, err := orm.Get[schema.Cert](h.db, key("admin", "cert-adnexus-pq")); !errors.Is(err, orm.ErrNotFound) {
		t.Fatalf("a row was left behind: %v", err)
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
