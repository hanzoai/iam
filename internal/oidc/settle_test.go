// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/testdb"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const settlePassword = "correct horse battery staple"

// registeredInHanzo makes the account a failed founding leaves behind: a person the
// application registered, in the application's own org, with no org of their own.
// The application does not found at first, which is how the store leaves it; the
// caller then makes it a founding application, as it is in production.
func registeredInHanzo(t *testing.T, email string) (*schema.Application, orm.DB, *schema.User, func() map[string]any) {
	t.Helper()
	bindBooks(t, books{})
	srv, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true})
	seedOrg(t, db, "hanzo")
	if _, env := signupReq(t, srv, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo", "password": settlePassword, "email": email,
	}); env["status"] != "ok" {
		t.Fatalf("signup: %v", env)
	}
	name := personalOrgSlug(email)
	user, err := store.GetUserByName(tctx(), db, "hanzo", name)
	if err != nil || user == nil {
		t.Fatalf("the account is not in hanzo: %v", err)
	}
	app, err := store.GetApplicationByClientId(tctx(), db, "hanzo-cloud")
	if err != nil || app == nil {
		t.Fatalf("application: %v", err)
	}
	app.OrgChoiceMode = orgChoiceCreate
	if err := app.UpdateCtx(tctx()); err != nil {
		t.Fatalf("make the application a founding one: %v", err)
	}
	// What the person's browser posts to sign in.
	signIn := func() map[string]any {
		_, body := do(t, srv, jsonReq("POST", PathLogin, map[string]string{
			"organization": "hanzo", "username": email, "password": settlePassword,
			"application": "hanzo-cloud", "clientId": "hanzo-cloud",
			"redirectUri": testRedirect, "scope": "openid", "type": "code",
		}))
		return decode(t, body)
	}
	return app, db, user, signIn
}

// A person the store left in `hanzo` is founded their own org the next time they
// prove who they are, and the first grant they are minted already names it.
func TestSettle_SignInFoundsTheOrgAStrandedAccountIsOwed(t *testing.T) {
	_, db, user, signIn := registeredInHanzo(t, "stranded@example.com")
	if user.SignupApplication != "hanzo-cloud" {
		t.Fatalf("signupApplication = %q", user.SignupApplication)
	}

	m := signIn()
	if m["status"] != "ok" {
		t.Fatalf("sign-in refused: %v", m)
	}

	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "stranded"); u != nil {
		t.Fatal("the account is still filed in hanzo")
	}
	moved, _ := store.GetUserByName(tctx(), db, "stranded", "stranded")
	if moved == nil {
		t.Fatal("the account is not in its own org")
	}
	if !moved.IsAdmin {
		t.Error("the account does not administer the org it was founded")
	}
	org, _ := store.GetOrganizationByName(tctx(), db, "stranded")
	if org == nil || !org.IsPersonal || org.Founder != moved.Model.Id() {
		t.Fatalf("org = %+v, want a personal org founded by the account", org)
	}
	founderKey(t, db, "stranded", "stranded/stranded")
	for _, s := range mustMemberships(t, db, "stranded/stranded") {
		if s.Org == "hanzo" {
			t.Fatal("the account kept a seat in hanzo")
		}
	}
	// The person is the same person: same stored id (what a token's subject and every
	// grant resolve), same username, same address, and the address still signs them in.
	if moved.Model.Id() != user.Model.Id() || moved.Name != user.Name || moved.Email != user.Email {
		t.Fatalf("identity changed: id %q -> %q, name %q -> %q, email %q -> %q",
			user.Model.Id(), moved.Model.Id(), user.Name, moved.Name, user.Email, moved.Email)
	}
	// And asking again founds nothing more, and signs in as before.
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("the same address no longer signs in: %v", m)
	}
	if n := countOrgsFoundedBy(t, db, moved.Model.Id()); n != 1 {
		t.Fatalf("the account founded %d orgs, want 1", n)
	}
}

// An org the person founded at the console is the org they work in: the founding is
// moving them into it, and nothing they hold in it — its key above all — is left
// naming an account that no longer exists.
func TestSettle_AdoptsTheOrgThePersonFoundedAndCarriesTheirKeys(t *testing.T) {
	_, db, user, signIn := registeredInHanzo(t, "builder@example.com")
	// Onboarding founds an org beside the account and moves nobody.
	if _, err := provision(tctx(), db, claim{owner: "hanzo", name: user.Name, slug: "builders", display: "Builders", personal: true}); err != nil {
		t.Fatalf("onboard: %v", err)
	}
	if k := founderKey(t, db, "builders", "hanzo/builder"); k == nil {
		t.Fatal("no key")
	}

	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("sign-in refused: %v", m)
	}

	if u, _ := store.GetUserByName(tctx(), db, "builders", "builder"); u == nil {
		t.Fatal("the account was not moved into the org it founded")
	}
	if n := countOrgsFoundedBy(t, db, user.Model.Id()); n != 1 {
		t.Fatalf("the account owns %d orgs, want the one it founded", n)
	}
	founderKey(t, db, "builders", "builders/builder") // the key follows its holder
	seats := mustMemberships(t, db, "builders/builder")
	if len(seats) != 1 || seats[0].Org != "builders" || seats[0].Role != store.RoleOwner {
		t.Fatalf("seats = %+v, want exactly the owner's seat in builders", seats)
	}
	if ghosts := mustMemberships(t, db, "hanzo/builder"); len(ghosts) != 0 {
		t.Fatalf("the old key still holds %d seat(s): %+v", len(ghosts), ghosts)
	}
}

// Staff are never signups. An account an operator provisioned into hanzo, an admin,
// and an account another application registered are left where they are.
func TestSettle_LeavesWhoWasNeverASignup(t *testing.T) {
	app, db, _, _ := registeredInHanzo(t, "someone@example.com")
	cases := map[string]*schema.User{
		"provisioned, no signup":    {Owner: "hanzo", Name: "lecce", Type: "normal-user"},
		"admin who signed up":       {Owner: "hanzo", Name: "z", Type: "normal-user", SignupApplication: "hanzo-cloud", IsAdmin: true},
		"another app's account":     {Owner: "hanzo", Name: "elsewhere", Type: "normal-user", SignupApplication: "hanzo-chat"},
		"a machine":                 {Owner: "hanzo", Name: "bot", Type: schema.ServiceAccount, SignupApplication: "hanzo-cloud"},
		"registered in another org": {Owner: "acme", Name: "carol", Type: "normal-user", SignupApplication: "hanzo-cloud"},
	}
	for what, u := range cases {
		got, err := Settle(tctx(), db, app, u)
		if err != nil || got != u {
			t.Errorf("%s: Settle = (%v, %v), want the account untouched", what, got, err)
		}
	}
}

// A founding that fails costs the person nothing. Charter deletes an account whose
// founding failed because it was made for that founding; an account someone already
// uses is never deleted for the store's trouble.
func TestSettle_AFailureKeepsTheAccount(t *testing.T) {
	app, db, user, signIn := registeredInHanzo(t, "unlucky@example.com")
	got, err := Settle(tctx(), testdb.Unreadable(db, "organizations"), app, user)
	if err == nil {
		t.Fatal("Settle reported success with the org registry unreadable")
	}
	if got != user {
		t.Fatalf("Settle returned %v, want the account as it was", got)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "unlucky"); u == nil || u.IsDeleted {
		t.Fatal("a failed founding deleted the account")
	}
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("the person who proved who they are was refused: %v", m)
	}
}

func countOrgsFoundedBy(t *testing.T, db orm.DB, founder string) int {
	t.Helper()
	orgs, err := orm.TypedQuery[schema.Organization](db).Filter("Founder=", founder).GetAll(context.Background())
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		t.Fatalf("orgs: %v", err)
	}
	return len(orgs)
}

// An account that arrived through an invitation was put in its org by that org's
// admin. It is a member there, and founding nothing is what its signup said.
func TestSettle_LeavesAnInvitedMember(t *testing.T) {
	app, db, user, _ := registeredInHanzo(t, "invited@example.com")
	user.Invitation = "hanzo/welcome"
	got, err := Settle(tctx(), db, app, user)
	if err != nil || got != user {
		t.Fatalf("Settle = (%v, %v), want the invited member untouched", got, err)
	}
}

// Someone an operator seated as an owner or admin of the org is not a customer who
// landed in it, whatever the account's own flags say.
func TestSettle_LeavesWhoAnOperatorSeatedAboveMember(t *testing.T) {
	app, db, user, _ := registeredInHanzo(t, "seated@example.com")
	seedMembership(t, db, "hanzo/seated", "hanzo", store.RoleAdmin)
	got, err := Settle(tctx(), db, app, user)
	if err != nil || got != user {
		t.Fatalf("Settle = (%v, %v), want the seated account untouched", got, err)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "seated"); u == nil {
		t.Fatal("the seated account was moved")
	}
}

// What the person signs in with and holds in other orgs moves with them: a wallet
// linked to the account, and the seat they hold in a company org — at the role they
// held it.
func TestSettle_CarriesWalletsAndSeatsAtTheirRole(t *testing.T) {
	_, db, user, signIn := registeredInHanzo(t, "carry@example.com")
	seedOrg(t, db, "acme")
	seedMembership(t, db, "hanzo/carry", "acme", store.RoleAdmin)
	w := orm.New[schema.Wallet](db)
	w.Owner, w.User, w.Chain, w.Address = "hanzo", "carry", "evm", "0x00000000000000000000000000000000000000aa"
	w.SetId("wallet-carry")
	if err := w.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}

	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("sign-in refused: %v", m)
	}

	if ws, _ := store.WalletsOf(tctx(), db, "carry", "carry"); len(ws) != 1 {
		t.Fatalf("the wallet did not follow the account: %d under the new owner", len(ws))
	}
	if ws, _ := store.WalletsOf(tctx(), db, "hanzo", "carry"); len(ws) != 0 {
		t.Fatalf("%d wallet(s) still name the old owner", len(ws))
	}
	seat, _ := store.GetMembership(tctx(), db, "carry/carry", "acme")
	if seat == nil || seat.Role != store.RoleAdmin {
		t.Fatalf("seat in acme = %+v, want an admin seat under the new key", seat)
	}
	if ghost, _ := store.GetMembership(tctx(), db, "hanzo/carry", "acme"); ghost != nil {
		t.Fatal("the old key still holds a seat in acme")
	}
	if user.Model.Id() == "" {
		t.Fatal("no id")
	}
}

// A key filed in the org the account leaves stops answering the day it moves, so the
// move is refused and the account stays where it is, working, until it is re-filed.
func TestSettle_RefusesToStrandAKeyFiledInTheOldOrg(t *testing.T) {
	app, db, user, signIn := registeredInHanzo(t, "keyed@example.com")
	k := orm.New[schema.Key](db)
	k.Owner, k.Name, k.User = "hanzo", "ci", "hanzo/keyed"
	k.SetId("hanzo/ci")
	if err := k.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	got, err := Settle(tctx(), db, app, user)
	if err == nil || got != user {
		t.Fatalf("Settle = (%v, %v), want a refusal and the account as it was", got, err)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "keyed"); u == nil {
		t.Fatal("the account moved out from under its key")
	}
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("the person was refused: %v", m)
	}
}

// A founding that stopped after the account moved is finished by the next one: what
// it left under the old key follows, though the account is already where it should be.
func TestSettle_AReplayCarriesWhatTheStoppedFoundingLeft(t *testing.T) {
	_, db, user, signIn := registeredInHanzo(t, "replay@example.com")
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("sign-in refused: %v", m)
	}
	// The founding "stopped": a key is still held by the old identity.
	k := orm.New[schema.Key](db)
	k.Owner, k.Name, k.User = "replay", "late", "hanzo/replay"
	k.SetId("replay/late")
	if err := k.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if _, err := provision(tctx(), db, claim{owner: "hanzo", name: "replay", slug: "replay", display: "replay", personal: true, move: true}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	got, _ := orm.Get[schema.Key](db, "replay/late")
	if got == nil || got.User != "replay/replay" {
		t.Fatalf("key = %+v, want it held by replay/replay", got)
	}
	_ = user
}

// books is a stand-in for the host's ledger: the wallets that hold money, by "owner/name".
type books map[string]bool

func (b books) Holds(_ context.Context, owner, name string) (bool, error) {
	return b[owner+"/"+name], nil
}

// bindBooks installs the ledger for the test and takes it away after.
func bindBooks(t *testing.T, l Ledger) {
	t.Helper()
	BindLedger(l)
	t.Cleanup(func() { BindLedger(nil) })
}

// brokenBooks cannot be read.
type brokenBooks struct{}

func (brokenBooks) Holds(context.Context, string, string) (bool, error) {
	return false, errors.New("ledger unavailable")
}

// stalledBooks never answers; it returns when the question is withdrawn.
type stalledBooks struct{}

func (stalledBooks) Holds(ctx context.Context, _, _ string) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

// A ledger that hangs costs the sign-in its deadline and no more: the question is
// withdrawn, and the account, whose wallet cannot be known to be empty, stays where it is.
func TestSettle_ALedgerThatHangsIsAskedForOnlyItsDeadline(t *testing.T) {
	app, db, user, signIn := registeredInHanzo(t, "slow@example.com")
	BindLedger(stalledBooks{})

	answered := make(chan *schema.User, 1)
	go func() {
		got, _ := Settle(tctx(), db, app, user)
		answered <- got
	}()
	var got *schema.User
	select {
	case got = <-answered:
	case <-time.After(ledgerDeadline + 2*time.Second):
		t.Fatalf("Settle is still waiting on a ledger that never answers, want it back in about %v", ledgerDeadline)
	}
	if got != user {
		t.Errorf("Settle returned %v, want the account as it was", got)
	}
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("the person was refused: %v", m)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "slow"); u == nil {
		t.Fatal("the account was moved on a balance nobody could read")
	}
}

// A balance is the money's own book's to carry. The wallet of an account in `hanzo`
// is ledger wallet:<name> under org hanzo, and the org the move founds spends its own
// pool, so a move before the carry leaves the money where its owner can no longer
// spend it. An account whose wallet holds anything is left where it is, working, and
// is founded the first time it signs in after the carry; one the ledger cannot answer
// for is left too, and so is every account when no ledger was bound.
func TestSettle_LeavesAnAccountHoldingMoneyUntilItIsCarried(t *testing.T) {
	app, db, user, signIn := registeredInHanzo(t, "funded@example.com")
	ledger := books{"hanzo/funded": true}
	BindLedger(ledger)

	for what, l := range map[string]Ledger{"money held": ledger, "ledger unreadable": brokenBooks{}, "no ledger bound": nil} {
		BindLedger(l)
		got, _ := Settle(tctx(), db, app, user)
		if got != user {
			t.Errorf("%s: Settle returned %v, want the account as it was", what, got)
		}
		if m := signIn(); m["status"] != "ok" {
			t.Fatalf("%s: the person was refused: %v", what, m)
		}
		if u, _ := store.GetUserByName(tctx(), db, "hanzo", "funded"); u == nil {
			t.Fatalf("%s: the account was moved out from under its balance", what)
		}
	}

	// The carry reads the wallet at zero, and the next sign-in founds the org.
	BindLedger(books{})
	if m := signIn(); m["status"] != "ok" {
		t.Fatalf("sign-in refused after the carry: %v", m)
	}
	if u, _ := store.GetUserByName(tctx(), db, "funded", "funded"); u == nil {
		t.Fatal("the carried account was not founded its org")
	}
}
