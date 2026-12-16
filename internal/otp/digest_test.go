// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package otp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The row says nothing about the code: not the code, and not a digest anybody
// without the signing key could search a million codes against.
func TestTheRecordDoesNotHoldTheCode(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	r := &recorder{}
	bind(t, r)
	ada := account(t, db, "hanzo", "ada", "ada@example.com", "")
	if err := Issue(ctx, db, "hanzo", "ada@example.com", "", ada, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	rec, err := store.GetLatestVerificationRecord(ctx, db, "hanzo", "ada@example.com")
	if err != nil || rec == nil {
		t.Fatalf("no record filed: %v", err)
	}
	if rec.Digest == "" {
		t.Fatal("the record carries no digest")
	}
	// The id and the digest are random text, which can spell six digits by chance.
	bare := *rec
	bare.Name, bare.Digest = "", ""
	raw, err := json.Marshal(&bare)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), r.code(0)) || strings.Contains(string(raw), `"code"`) {
		t.Fatalf("the stored record holds the code: %s", raw)
	}
	if digest([]byte("another key"), rec, r.code(0)) == rec.Digest {
		t.Fatal("the digest does not depend on the key")
	}
}

// A digest belongs to the record it was made for: every field that says whose code
// it is and what it is for is under it, so it cannot be carried to another row.
func TestADigestIsBoundToItsRecord(t *testing.T) {
	key := []byte("k")
	base := schema.VerificationRecord{Owner: "hanzo", Name: "n", User: "hanzo/ada", Purpose: "", Receiver: "ada@example.com"}
	want := digest(key, &base, "424242")
	for name, change := range map[string]func(*schema.VerificationRecord){
		"owner":    func(r *schema.VerificationRecord) { r.Owner = "lux" },
		"name":     func(r *schema.VerificationRecord) { r.Name = "m" },
		"user":     func(r *schema.VerificationRecord) { r.User = "hanzo/bob" },
		"purpose":  func(r *schema.VerificationRecord) { r.Purpose = PurposeJoin },
		"receiver": func(r *schema.VerificationRecord) { r.Receiver = "bob@example.com" },
		// The same bytes split differently between two fields.
		"boundary": func(r *schema.VerificationRecord) { r.Owner, r.Name = "hanzon", "" },
	} {
		moved := base
		change(&moved)
		if digest(key, &moved, "424242") == want {
			t.Errorf("changing the %s leaves the digest as it was", name)
		}
	}
}

// A record with no digest accepts nothing, the empty code included.
func TestARecordWithoutADigestIsRefused(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	now := time.Now()
	ada := account(t, db, "hanzo", "ada", "ada@example.com", "")
	if err := store.AddVerificationRecord(ctx, db, &schema.VerificationRecord{
		Owner: "hanzo", Name: "old", Type: Email, Receiver: "ada@example.com", User: "hanzo/ada", Time: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"", "424242"} {
		if ok, _ := Consume(ctx, db, ada, "ada@example.com", code, now); ok {
			t.Errorf("a record without a digest accepted %q", code)
		}
	}
}

// With no signing key there is nothing to digest under: no code is filed or sent,
// and a code already filed is refused rather than compared some other way.
func TestNoSigningKeyMeansNoCodes(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	r := &recorder{}
	bind(t, r)

	bare := openKeyless(t)
	if err := Issue(ctx, bare, "hanzo", "ada@example.com", "", nil, now); err == nil {
		t.Error("a code was issued with no signing key")
	}
	if rec, _ := store.GetLatestVerificationRecord(ctx, bare, "hanzo", "ada@example.com"); rec != nil || len(r.sent) != 0 {
		t.Errorf("a refused issue left a record (%v) or sent %d messages", rec != nil, len(r.sent))
	}

	db := openDB(t)
	ada := account(t, db, "hanzo", "ada", "ada@example.com", "")
	file(t, db, "hanzo", "ada@example.com", "hanzo/ada", "424242", now)
	keyring.Forget("cert-test")
	if ok, err := Consume(ctx, db, ada, "ada@example.com", "424242", now); ok || err == nil {
		t.Errorf("with the key gone: ok=%v err=%v, want a refusal and an error", ok, err)
	}
}
