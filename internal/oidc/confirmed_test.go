// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func walletLinked(t *testing.T, db orm.DB, owner, name string) {
	t.Helper()
	w := orm.New[schema.Wallet](db)
	w.Owner, w.User, w.Chain, w.Address = owner, name, "evm", "0x00000000000000000000000000000000000000b"+name[:1]
	w.SetId("wallet-" + owner + "-" + name)
	if err := w.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
}

func mintCode(t *testing.T, db orm.DB, app *schema.Application, user string) error {
	t.Helper()
	_, err := MintFor(tctx(), db, app, user, Mint{Type: "code", RedirectUri: testRedirect, CodeChallenge: "c", Scope: "openid"})
	return err
}

// An account that signs in with a wallet alone and holds no address a code proved
// is granted nothing, whichever door asks: not the wallet door, and not a session
// it opened before the address was required. The grant is the one mint path's.
func TestMintFor_RefusesAWalletOnlyAccountUntilItHoldsAnAddress(t *testing.T) {
	_, db := newServer(t)
	app := seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true})
	seedOrg(t, db, "hanzo")

	bare := orm.New[schema.User](db) // a wallet, no address, no password
	bare.Owner, bare.Name, bare.Type = "hanzo", "bare", "normal-user"
	bare.SetId("hanzo/bare")
	if err := bare.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	walletLinked(t, db, "hanzo", "bare")

	if err := mintCode(t, db, app, "hanzo/bare"); !errors.Is(err, ErrEmailRequired) {
		t.Fatalf("a wallet-only account with no address was granted a code: %v", err)
	}
	if need, _ := NeedsEmail(tctx(), db, bare); !need {
		t.Fatal("NeedsEmail does not name the wallet-only account")
	}

	// A password lifts nothing: a person can set one on their own row, and it proves
	// no address. Neither does an address nobody proved.
	bare.PasswordHash = "$argon2id$x"
	bare.Email = "typed@example.com"
	if err := bare.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if err := mintCode(t, db, app, "hanzo/bare"); !errors.Is(err, ErrEmailRequired) {
		t.Fatalf("an address and a password nobody proved lifted the rule: %v", err)
	}
	bare.PasswordHash = ""
	// Holding an address a code proved is what lifts it.
	bare.Email, bare.EmailVerified = "bare@example.com", true
	if err := bare.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if err := mintCode(t, db, app, "hanzo/bare"); err != nil {
		t.Fatalf("a confirmed wallet account was refused: %v", err)
	}
	// A person with no wallet and no address is not this rule's: a password account
	// with no address already exists, and PUT /v1/iam/address is how it proves one.
	plain := orm.New[schema.User](db)
	plain.Owner, plain.Name, plain.Type = "hanzo", "plain", "normal-user"
	plain.SetId("hanzo/plain")
	if err := plain.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if err := mintCode(t, db, app, "hanzo/plain"); errors.Is(err, ErrEmailRequired) {
		t.Fatalf("an account with no wallet was refused for want of an address: %v", err)
	}
}

// confirmed is derived from the address and its proof on every save and every
// response, so no body can claim it and no stored row can disagree with the fields
// it summarizes — including a row saved before the field existed.
func TestUser_ConfirmedIsDerived(t *testing.T) {
	_, db := newServer(t)
	u := orm.New[schema.User](db)
	u.Owner, u.Name, u.Confirmed = "hanzo", "claimant", true // a body claiming it
	u.SetId("hanzo/claimant")
	if err := u.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if u.Confirmed {
		t.Fatal("a writer's claim to confirmed was kept")
	}
	u.Email = "claimant@example.com"
	if err := u.UpdateCtx(tctx()); err != nil || u.Confirmed {
		t.Fatalf("an address nobody proved reads confirmed: %v", err)
	}
	u.EmailVerified = true
	if err := u.UpdateCtx(tctx()); err != nil || !u.Confirmed {
		t.Fatalf("a proven address does not read confirmed: %v", err)
	}
	stale := *u
	stale.Confirmed = false // a row saved before the field existed
	if !stale.Mask().Confirmed {
		t.Fatal("a response answers from the stored flag, not the fields")
	}
}

// A refresh is refused for an account that signs in with a wallet and holds no
// proven address, and the refusal consumes nothing: once the address is proven the
// SAME refresh token rotates, with no new sign-in. A live chain does not run for
// ever on a rule the account never met.
func TestRefresh_AnUnconfirmedWalletAccountWaitsForItsAddress(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	tok := grantViaPKCE(t, app, "pub", "openid offline_access")
	held := tok["refresh_token"].(string)

	// Made unconfirmed after it signed in: a wallet, and no address a code proved.
	u, err := store.GetUserByName(tctx(), db, "hanzo", "alice")
	if err != nil || u == nil {
		t.Fatal(err)
	}
	u.Email, u.EmailVerified, u.PasswordHash = "", false, ""
	if err := u.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	walletLinked(t, db, "hanzo", "alice")

	status, out := refresh(t, app, "pub", held, nil)
	if status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh of an unconfirmed wallet account = %d %v, want 400 invalid_grant", status, out)
	}
	u.Email, u.EmailVerified = "alice@hanzo.ai", true
	if err := u.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if status, out := refresh(t, app, "pub", held, nil); status != 200 {
		t.Fatalf("the same refresh token after the address was proven = %d %v, want 200", status, out)
	}
}

// The password grant is a door like the rest: an account that signs in with a wallet
// and holds no address a code proved is granted nothing by it either, and the
// refusal is the one the other doors give. The refusal comes after the password is
// checked, so it is no oracle for who holds a wallet; once the address is proven the
// same request is answered.
func TestPasswordGrant_RefusesAnUnconfirmedWalletAccount(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret"})
	seedUser(t, db, "alice", "alice@hanzo.ai", "correct horse") // an address, never proven
	walletLinked(t, db, "hanzo", "alice")
	grant := func(password string) (*http.Response, map[string]any) {
		return postToken(t, app, url.Values{
			"grant_type": {"password"}, "client_id": {"hanzo-console"}, "client_secret": {"top-secret"},
			"username": {"alice@hanzo.ai"}, "password": {password}, "scope": {"openid offline_access"},
		})
	}

	resp, tok := grant("correct horse")
	requireError(t, resp, tok, 400, "invalid_grant")
	if tok["access_token"] != nil || tok["refresh_token"] != nil || tok["id_token"] != nil {
		t.Fatalf("the refused grant still carried a token: %v", tok)
	}
	if desc := tok["error_description"]; desc != ErrEmailRequired.Error() {
		t.Fatalf("error_description = %v, want %q", desc, ErrEmailRequired.Error())
	}
	// A wrong password is answered as a wrong password, not as the missing address.
	resp, tok = grant("wrong horse")
	requireError(t, resp, tok, 400, "invalid_grant")
	if desc := tok["error_description"]; desc == ErrEmailRequired.Error() {
		t.Fatalf("a wrong password was answered with the address rule: %v", tok)
	}

	u, err := store.GetUserByName(tctx(), db, "hanzo", "alice")
	if err != nil || u == nil {
		t.Fatal(err)
	}
	u.EmailVerified = true
	if err := u.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	resp, tok = grant("correct horse")
	if resp.StatusCode != 200 || tok["access_token"] == nil {
		t.Fatalf("a confirmed account was refused: %d %v", resp.StatusCode, tok)
	}
}
