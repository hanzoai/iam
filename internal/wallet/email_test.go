// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"fmt"
	"strings"
	"testing"

	luxcrypto "github.com/luxfi/geth/crypto"
	wc "github.com/luxwallet/connect/go/walletconnect"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Every account holds an address a code proved, and a wallet is no exception.

// Nothing is written for a refused sign-up: no account, no link, no org.
func nothingWritten(t *testing.T, db orm.DB) {
	t.Helper()
	if u := users(t, db); len(u) != 0 {
		t.Fatalf("a refused wallet sign-up left %d account(s)", len(u))
	}
	if w := wallets(t, db); len(w) != 0 {
		t.Fatalf("a refused wallet sign-up left %d wallet link(s)", len(w))
	}
	if orgs, _ := orm.TypedQuery[schema.Organization](db).GetAll(tctx()); len(orgs) != 1 { // the application's own
		t.Fatalf("a refused wallet sign-up left %d organization(s), want only the application's", len(orgs))
	}
}

func TestWalletSignupWithoutAnEmailIsRefused(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true, orgChoice: "create"})

	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b := body(a, wc.ChainEVM, addr, msg, sig)
	b["email"] = "" // stated: the page sent none

	code, m := post(t, app, PathVerify, b, nil)
	if code != 400 || m["code"] != oidc.CodeEmailRequired {
		t.Fatalf("a wallet sign-up with no email = %d %v, want 400 %s", code, m, oidc.CodeEmailRequired)
	}
	nothingWritten(t, db)

	// An address with no code to prove it is no better.
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["email"] = "holder@example.com"
	if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != oidc.CodeEmailRequired {
		t.Fatalf("a wallet sign-up with an unproven email = %d %v, want 400 %s", code, m, oidc.CodeEmailRequired)
	}
	nothingWritten(t, db)
}

func TestWalletSignupWithADisposableEmailIsRefused(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true, orgChoice: "create"})

	for _, email := range []string{"x@mailinator.com", "bulk@euploading.com", "y@sub.tempmail.com", "relay@duck.com"} {
		ch := mintFor(t, app, "evm")
		msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
		b := body(a, wc.ChainEVM, addr, msg, sig)
		b["email"], b["code"] = email, "123456"
		code, m := post(t, app, PathVerify, b, nil)
		if code != 400 || m["code"] != CodeEmailInvalid || m["msg"] == "" {
			t.Fatalf("a wallet sign-up with %s = %d %v, want 400 %s", email, code, m, CodeEmailInvalid)
		}
		nothingWritten(t, db)
	}
}

func TestWalletSignupWithARealEmailLandsAfterVerification(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true, orgChoice: "create"})
	const email = "real.person@example.com"

	// A wrong code lands nothing, and costs the person only the code they typed.
	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b := body(a, wc.ChainEVM, addr, msg, sig)
	good := codeTo(t, a, email)
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}
	b["email"], b["code"] = email, wrong
	if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != CodeEmailCode {
		t.Fatalf("a wrong code = %d %v, want 400 %s", code, m, CodeEmailCode)
	}
	nothingWritten(t, db)

	// The right code lands it: its own org, the address confirmed, the wallet linked.
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["email"], b["code"] = email, good
	code, m := post(t, app, PathVerify, b, nil)
	account := okData(t, code, m)

	owner, name, _ := strings.Cut(account, "/")
	u, err := store.GetUserByName(tctx(), db, owner, name)
	if err != nil || u == nil {
		t.Fatalf("the account %s is missing: %v", account, err)
	}
	if u.Owner == "hanzo" {
		t.Fatalf("the account was filed in hanzo: %s", account)
	}
	if u.Email != email || !u.EmailVerified || !u.Confirmed {
		t.Fatalf("email=%q verified=%v confirmed=%v, want the proven address and confirmed", u.Email, u.EmailVerified, u.Confirmed)
	}
	if w := wallets(t, db); len(w) != 1 || w[0].Owner != u.Owner || w[0].User != u.Name {
		t.Fatalf("wallets = %+v, want one linked to %s", w, account)
	}
	// And the same address cannot be claimed by a second wallet.
	other, err := luxcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherAddr := strings.ToLower(luxcrypto.PubkeyToAddress(other.PublicKey).Hex())
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, other, ch, wc.ChainEVM, otherAddr)
	b = body(a, wc.ChainEVM, otherAddr, msg, sig)
	b["email"], b["code"] = email, codeTo(t, a, "another@example.com")
	if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != CodeEmailCode {
		t.Fatalf("a second wallet claiming the same address = %d %v, want 400 %s (held reads as a wrong code)", code, m, CodeEmailCode)
	}
}

// An account that signs in with a wallet alone, made before an address was
// required, is unconfirmed: it signs in only once it has confirmed one, supplied in
// the same request that proves the wallet.
func TestAWalletOnlyAccountIsUnconfirmedUntilItConfirmsAnAddress(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true})

	// The account as it stands in production: a wallet, no address, no password.
	legacy := orm.New[schema.User](db)
	legacy.Owner, legacy.Name, legacy.Type = "hanzo", "wallet_evm_legacy", "normal-user"
	legacy.SetId("hanzo/wallet_evm_legacy")
	if err := legacy.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	link := orm.New[schema.Wallet](db)
	link.Owner, link.User, link.Chain, link.Address = "hanzo", "wallet_evm_legacy", "evm", addr
	link.SetId("wallet-legacy")
	if err := link.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "wallet_evm_legacy"); u.Confirmed {
		t.Fatal("a wallet-only account reads confirmed")
	}

	// It asked to sign in with nothing but its wallet: refused, and told why.
	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b := body(a, wc.ChainEVM, addr, msg, sig)
	b["email"] = ""
	b["method"] = "login"
	code, m := post(t, app, PathVerify, b, nil)
	if code != 400 || m["code"] != oidc.CodeEmailRequired {
		t.Fatalf("an unconfirmed wallet account signing in bare = %d %v, want 400 %s", code, m, oidc.CodeEmailRequired)
	}

	// Disposable and unproven addresses do not confirm it.
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["method"], b["email"], b["code"] = "login", "x@mailinator.com", "123456"
	if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != CodeEmailInvalid {
		t.Fatalf("a disposable address = %d %v, want 400 %s", code, m, CodeEmailInvalid)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "wallet_evm_legacy"); u.Confirmed || u.Email != "" {
		t.Fatalf("the account confirmed with an address it did not prove: %+v", u)
	}

	// A real address, proven, confirms it and signs it in as the SAME account.
	const email = "now.confirmed@example.com"
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["method"], b["email"], b["code"] = "login", email, codeTo(t, a, email)
	code, m = post(t, app, PathVerify, b, nil)
	if got := okData(t, code, m); got != "hanzo/wallet_evm_legacy" {
		t.Fatalf("signed in as %q, want the same account hanzo/wallet_evm_legacy", got)
	}
	u, _ := store.GetUserByName(tctx(), db, "hanzo", "wallet_evm_legacy")
	if !u.Confirmed || u.Email != email || !u.EmailVerified {
		t.Fatalf("after confirming: %+v", u)
	}

	// From then on it signs in with its wallet alone.
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["method"], b["email"] = "login", ""
	code, m = post(t, app, PathVerify, b, nil)
	if got := okData(t, code, m); got != "hanzo/wallet_evm_legacy" {
		t.Fatalf("a confirmed wallet account signed in as %q", got)
	}
}

// A wrong guess at the code is counted, and stays counted: the wallet door spends the
// code with the account, inside a transaction that rolls back on a refusal, so the
// miss is recorded outside it. Without that the bound on guesses never binds and a
// six-digit code is a million tries at an address nobody owns.
func TestWalletSignupCountsWrongCodes(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true, orgChoice: "create"})
	const email = "guessed@example.com"
	good := codeTo(t, a, email)

	for n := 0; n < otp.MaxAttempts; n++ {
		ch := mintFor(t, app, "evm")
		msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
		b := body(a, wc.ChainEVM, addr, msg, sig)
		guess := fmt.Sprintf("%06d", 100000+n)
		if guess == good {
			guess = "999999"
		}
		b["email"], b["code"] = email, guess
		if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != CodeEmailCode {
			t.Fatalf("guess %d = %d %v, want 400 %s", n+1, code, m, CodeEmailCode)
		}
	}
	// The run is spent: the right code no longer lands anything.
	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b := body(a, wc.ChainEVM, addr, msg, sig)
	b["email"], b["code"] = email, good
	if code, m := post(t, app, PathVerify, b, nil); code != 400 || m["code"] != CodeEmailCode {
		t.Fatalf("the right code after %d wrong ones = %d %v, want it refused", otp.MaxAttempts, code, m)
	}
	nothingWritten(t, db)
}

// Confirming an address is recorded as PUT /v1/iam/address records one added —
// which field, which application, never the address or the code — and an address
// someone else holds is answered as a wrong code.
func TestConfirmingAnAddressIsRecordedAndNeverReplacesOne(t *testing.T) {
	app, db := newServer(t)
	a := seed(t, db, opts{signup: true})
	legacy := orm.New[schema.User](db)
	legacy.Owner, legacy.Name, legacy.Type = "hanzo", "wallet_evm_audited", "normal-user"
	legacy.SetId("hanzo/wallet_evm_audited")
	if err := legacy.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	link := orm.New[schema.Wallet](db)
	link.Owner, link.User, link.Chain, link.Address = "hanzo", "wallet_evm_audited", "evm", addr
	link.SetId("wallet-audited")
	if err := link.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	const email = "audited@example.com"
	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b := body(a, wc.ChainEVM, addr, msg, sig)
	b["method"], b["email"], b["code"] = "login", email, codeTo(t, a, email)
	if code, m := post(t, app, PathVerify, b, nil); code != 200 {
		t.Fatalf("confirm = %d %v", code, m)
	}
	logs, err := orm.TypedQuery[schema.AuditLog](db).Filter("Action=", schema.ActionAddress).GetAll(tctx())
	if err != nil || len(logs) != 1 || logs[0].User != "hanzo/wallet_evm_audited" ||
		strings.Contains(logs[0].Object, email) || !strings.Contains(logs[0].Object, `"field":"email"`) {
		t.Fatalf("audit = %+v (%v), want one row for the account naming the field and not the address", logs, err)
	}
	// Once confirmed, a later request carrying another address does not replace it.
	ch = mintFor(t, app, "evm")
	msg, sig = signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b = body(a, wc.ChainEVM, addr, msg, sig)
	b["method"], b["email"], b["code"] = "login", "other@example.com", codeTo(t, a, "other@example.com")
	if code, _ := post(t, app, PathVerify, b, nil); code != 200 {
		t.Fatalf("a confirmed account's sign-in = %d", code)
	}
	if u, _ := store.GetUserByName(tctx(), db, "hanzo", "wallet_evm_audited"); u.Email != email {
		t.Fatalf("a confirmed address was replaced: %q", u.Email)
	}
}
