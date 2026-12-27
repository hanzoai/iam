// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"testing"
	"time"

	"hanzo.ai/iam/internal/faultdb"
)

// Two sign-ups with one wallet make one account. The one whose commit is refused
// runs again, signs in to the account the other made, and reports no wallet bound.
func TestAWalletIsBoundByTheRunThatCommits(t *testing.T) {
	db, in := capStore(t)
	c := Cap{IP: 9, Subnet: 9, Window: time.Hour}
	now := time.Now().UTC()
	var first signin
	// The transaction before it checks the code.
	again := &faultdb.Rerun{DB: db, Skip: 1, Between: func() {
		var err error
		if first, err = create(db, in, c, "203.0.113.7", 1, now); err != nil {
			t.Fatal(err)
		}
	}}
	second := in
	second.Cap, second.Email = c, "second@example.com"
	code, err := deliverTo(db, in.App.Organization, second.Email, now)
	if err != nil {
		t.Fatal(err)
	}
	second.Code = code
	got, err := resolve(tctx(), again, second, "0x0000000000000000000000000000000000000001", now)
	if err != nil || !again.Ran() {
		t.Fatalf("%v, ran=%v", err, again.Ran())
	}
	if got.bound != nil || got.user.Owner != first.user.Owner || got.user.Name != first.user.Name {
		t.Fatalf("bound %v, account %s/%s, want none and %s/%s", got.bound, got.user.Owner, got.user.Name, first.user.Owner, first.user.Name)
	}
	if n := rows(t, db); n.users != 1 || n.wallets != 1 {
		t.Errorf("%+v", n)
	}
}
