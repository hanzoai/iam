// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package organizations_test

import (
	"context"
	"testing"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/organizations"
	"hanzo.ai/iam/pkg/store"
)

func TestCreateAndUpdate_PreserveBalanceMirrorsAndFounder(t *testing.T) {
	db := freshDB(t)
	api := &organizations.OrganizationAPI{DB: db}
	ctx := context.Background()

	in := createIn(policy.AdminOrg, "acme")
	in.DisplayName = "Acme"
	in.OrgBalance = 999.99
	in.UserBalance = 500.00
	in.BalanceCredit = 250.00
	in.BalanceCurrency = "usd"

	created, err := api.Create(ctx, in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.OrgBalance != 0 || created.UserBalance != 0 || created.BalanceCredit != 0 || created.BalanceCurrency != "" {
		t.Fatalf("Create accepted client-supplied balance mirrors: %+v", created)
	}

	// Simulate authoritative Commerce balance mirrors and onboarding founder stored on row.
	stored, err := store.GetOrganizationByName(ctx, db, "acme")
	if err != nil || stored == nil {
		t.Fatalf("lookup acme: %v", err)
	}
	stored.Founder = "user-uuid-founder-1"
	stored.OrgBalance = 123.45
	stored.UserBalance = 67.89
	stored.BalanceCredit = 50.00
	stored.BalanceCurrency = "usd"
	if err := stored.UpdateCtx(ctx); err != nil {
		t.Fatalf("seed stored mirrors: %v", err)
	}

	// An admin Update omitting/spoofing Founder and balance fields must preserve stored values.
	upd := updateIn(policy.AdminOrg, "acme")
	upd.DisplayName = "Acme Renamed"
	upd.Founder = "attacker-founder"
	upd.OrgBalance = 0
	upd.UserBalance = 0
	upd.BalanceCredit = 999999
	upd.BalanceCurrency = "eur"

	updated, err := api.Update(ctx, upd)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.DisplayName != "Acme Renamed" {
		t.Fatalf("DisplayName = %q, want Acme Renamed", updated.DisplayName)
	}

	after, err := store.GetOrganizationByName(ctx, db, "acme")
	if err != nil || after == nil {
		t.Fatalf("reload acme: %v", err)
	}
	if after.Founder != "user-uuid-founder-1" {
		t.Fatalf("Founder clobbered: got %q, want user-uuid-founder-1", after.Founder)
	}
	if after.OrgBalance != 123.45 || after.UserBalance != 67.89 || after.BalanceCredit != 50.00 || after.BalanceCurrency != "usd" {
		t.Fatalf("balance mirrors clobbered: org=%v user=%v credit=%v cur=%q",
			after.OrgBalance, after.UserBalance, after.BalanceCredit, after.BalanceCurrency)
	}
}
