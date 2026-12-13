// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"context"
	"testing"

	"hanzo.ai/iam/pkg/schema"
)

func TestCreateAndUpdate_PreserveBalanceMirrorsAndIdentity(t *testing.T) {
	db := consentTestDB(t)
	api := New(db)
	ctx := context.Background()

	// Create must discard client-supplied balance mirrors.
	created, err := api.Create(ctx, &CreateInput{
		User: schema.User{
			Owner:           "hanzo",
			Name:            "alice",
			Email:           "alice@example.com",
			Balance:         888.88,
			BalanceCredit:   444.44,
			Currency:        "usd",
			BalanceCurrency: "usd",
		},
		Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Balance != 0 || created.BalanceCredit != 0 || created.Currency != "" || created.BalanceCurrency != "" {
		t.Fatalf("Create accepted client-supplied balance fields: %+v", created)
	}

	// Seed migrated user identity UUID + Commerce balance mirrors directly in store.
	stored, err := api.lookup(ctx, "hanzo", "alice")
	if err != nil || stored == nil {
		t.Fatalf("lookup: %v", err)
	}
	wantID := stored.Id
	stored.Balance = 42.75
	stored.BalanceCredit = 15.25
	stored.Currency = "usd"
	stored.BalanceCurrency = "usd"
	if err := stored.UpdateCtx(ctx); err != nil {
		t.Fatalf("seed stored balance mirrors: %v", err)
	}

	// Full-row profile update must preserve Id, Owner, Name, Email, and balance mirrors.
	updated, err := api.Update(ctx, &UpdateInput{
		User: schema.User{
			Owner:           "hanzo",
			Name:            "alice",
			Id:              "spoofed-victim-uuid",
			Email:           "alice@example.com",
			DisplayName:     "Alice Updated",
			Balance:         0,
			BalanceCredit:   99999,
			Currency:        "eur",
			BalanceCurrency: "eur",
		},
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.DisplayName != "Alice Updated" {
		t.Fatalf("DisplayName = %q, want Alice Updated", updated.DisplayName)
	}

	after, err := api.lookup(ctx, "hanzo", "alice")
	if err != nil || after == nil {
		t.Fatalf("reload: %v", err)
	}
	if after.Id != wantID || after.Owner != "hanzo" || after.Name != "alice" || after.Email != "alice@example.com" {
		t.Fatalf("identity mutated across update: id=%q (want %q) owner=%q name=%q email=%q",
			after.Id, wantID, after.Owner, after.Name, after.Email)
	}
	if after.Balance != 42.75 || after.BalanceCredit != 15.25 || after.Currency != "usd" || after.BalanceCurrency != "usd" {
		t.Fatalf("balance mirrors clobbered: bal=%v credit=%v cur=%q balCur=%q",
			after.Balance, after.BalanceCredit, after.Currency, after.BalanceCurrency)
	}
}
