// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/netip"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// lastSeat is a store holding an invitation with one seat, and what spends that
// seat for somebody else.
func lastSeat(t *testing.T) (rows orm.DB, inv *schema.Invitation, f *signupForm, taken func()) {
	t.Helper()
	_, rows = newServer(t)
	seedOrg(t, rows, "hanzo")
	seedOrg(t, rows, "acme")
	seedInvite(t, rows, schema.Invitation{Owner: "acme", Name: "team", Code: "acme-7f3k", Quota: 1, State: invitationActive})
	inv = inviteOf(t, rows, "acme", "team")
	f = &signupForm{Organization: "acme", Invitation: "acme-7f3k"}
	return rows, inv, f, func() {
		if ok, err := redeem(context.Background(), rows, inviteOf(t, rows, "acme", "team"), nil, f); err != nil || !ok {
			t.Fatalf("the other sign-up: ok=%v err=%v", ok, err)
		}
	}
}

// Of two sign-ups for the last seat, the one whose commit is refused runs again
// and has no seat.
func TestTheLastSeatIsSpentOnceAcrossARerun(t *testing.T) {
	rows, inv, f, taken := lastSeat(t)
	db := &faultdb.Rerun{DB: rows, Between: taken}
	if ok, err := redeem(context.Background(), db, inv, nil, f); err != nil || ok || !db.Ran() {
		t.Fatalf("ok=%v err=%v ran=%v, want no seat", ok, err, db.Ran())
	}
	if n := inviteOf(t, rows, "acme", "team").UsedCount; n != 1 {
		t.Errorf("%d seats spent of 1", n)
	}
}

// So has a join: the person is not told they were admitted to an org they are no
// member of.
func TestAJoinIsAdmittedByTheRunThatCommits(t *testing.T) {
	ctx := context.Background()
	rows, inv, f, taken := lastSeat(t)
	seedUser(t, rows, "dana", "dana@hanzo.ai", "pw")
	dana, err := store.GetUserByName(ctx, rows, "hanzo", "dana")
	if err != nil || dana == nil {
		t.Fatalf("%v %v", dana, err)
	}
	db := &faultdb.Rerun{DB: rows, Between: taken}
	if ok, err := join(ctx, db, inv, f, dana); err != nil || ok || !db.Ran() {
		t.Fatalf("ok=%v err=%v ran=%v, want no seat", ok, err, db.Ran())
	}
	if m, err := store.GetMembership(ctx, rows, dana.Owner+"/"+dana.Name, "acme"); err != nil || m != nil {
		t.Errorf("membership %v %v", m, err)
	}
}

// A registration that found the client on file, and runs again after that row was
// removed, answers the row it wrote.
func TestARegistrationAnswersTheRowItWrote(t *testing.T) {
	ctx := context.Background()
	_, rows := newServer(t)
	client := netip.MustParseAddr("203.0.113.7")
	app := func(display string) *schema.Application {
		a := orm.New[schema.Application](rows)
		a.Owner, a.Name, a.Organization, a.ClientId = "admin", "dyn-1", "hanzo", "dyn-1"
		a.DisplayName, a.Tags = display, []string{schema.TagDynamic}
		return a
	}
	if _, err := lodge(ctx, rows, app("old"), client); err != nil {
		t.Fatal(err)
	}
	db := &faultdb.Rerun{DB: rows, Between: func() {
		old, err := orm.Get[schema.Application](rows, "admin/dyn-1")
		if err != nil {
			t.Fatal(err)
		}
		if err := old.DeleteCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}}
	got, err := lodge(ctx, db, app("new"), client)
	if err != nil || got.DisplayName != "new" || !db.Ran() {
		t.Fatalf("answered %q, %v, ran=%v", got.DisplayName, err, db.Ran())
	}
}
