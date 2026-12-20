// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server_test

import (
	"context"
	"path/filepath"
	"regexp"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	iamstore "hanzo.ai/iam/pkg/store"
	"hanzo.ai/iam/server"
)

type mailbox struct{ bodies []string }

func (m *mailbox) Send(_ context.Context, msg server.Message) error {
	m.bodies = append(m.bodies, msg.Body)
	return nil
}

func proofDB(t *testing.T) orm.DB {
	t.Helper()
	_ = schema.Kinds()
	db, err := iamstore.Open("sqlite", filepath.Join(t.TempDir(), "proof.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// A code is digested under the platform signing cert's key, so a store with none issues none.
	c := orm.New[schema.Cert](db)
	c.Owner, c.Name, c.CryptoAlgorithm = "admin", "cert-test", schema.AlgMLDSA65
	c.SetId("admin/cert-test")
	if err := c.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	keyring.Set("cert-test", "test signing key")
	t.Cleanup(func() { keyring.Forget("cert-test") })
	return db
}

// A host that must know a person holds an address before it opens anything to them asks
// IAM to send a code and then to prove it: no account, no password, no token. The code is
// IAM's own (the one a sign-up proves an address with), filed under the org that asked, spent
// by the proof, and good for that address alone.
func TestAHostProvesAnAddressWithoutAnAccount(t *testing.T) {
	ctx := context.Background()
	db := proofDB(t)
	box := &mailbox{}
	server.BindSender(box)
	t.Cleanup(func() { server.BindSender(nil) })

	if err := server.SendAddressCode(ctx, db, "acme", "ceo@investor.example", "203.0.113.5"); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(box.bodies) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(box.bodies))
	}
	code := regexp.MustCompile(`\d{6}`).FindString(box.bodies[0])
	if code == "" {
		t.Fatalf("no code in %q", box.bodies[0])
	}

	for what, try := range map[string]func() (bool, error){
		"a wrong code":    func() (bool, error) { return server.ProveAddress(ctx, db, "acme", "ceo@investor.example", "000000") },
		"another address": func() (bool, error) { return server.ProveAddress(ctx, db, "acme", "other@investor.example", code) },
		"another org":     func() (bool, error) { return server.ProveAddress(ctx, db, "globex", "ceo@investor.example", code) },
		"an empty code":   func() (bool, error) { return server.ProveAddress(ctx, db, "acme", "ceo@investor.example", "") },
	} {
		if ok, err := try(); ok || err != nil {
			t.Errorf("%s proved the address: %v %v", what, ok, err)
		}
	}
	if ok, err := server.ProveAddress(ctx, db, "acme", "CEO@Investor.example ", code); !ok || err != nil {
		t.Fatalf("the right code did not prove the address: %v %v", ok, err)
	}
	if ok, _ := server.ProveAddress(ctx, db, "acme", "ceo@investor.example", code); ok {
		t.Fatal("a code proved the address twice")
	}
	if err := server.SendAddressCode(ctx, db, "acme", "not an address", ""); err == nil {
		t.Fatal("a code was sent to something that is not an address")
	}
}

// With no transport bound nothing is sent and nothing is proven: the refusal says so rather
// than reporting a delivery that could not happen.
func TestNoDeliveryNoProof(t *testing.T) {
	server.BindSender(nil)
	if err := server.SendAddressCode(context.Background(), proofDB(t), "acme", "ceo@investor.example", ""); err == nil {
		t.Fatal("a code was reported sent with no transport bound")
	}
}
