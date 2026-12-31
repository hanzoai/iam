// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A code is delivered to an ADDRESS and spent by an ACCOUNT, and the account a
// founding application registered works in an org of its own. The send resolves
// that account through its registration and the spend reads the account's own
// org, so the record has to be filed where the account lives — filed under the
// application's org, the code a person was sent could never be spent, and a
// self-service account could neither sign in with a code nor recover a forgotten
// password.

// foundedAccount signs someone up at a founding application that offers code
// sign-in, then binds a sender, and returns the server, its store and the sender.
// The account is made before any code could be sent, so its address is unproven:
// the state of every account made before delivery existed.
func foundedAccount(t *testing.T, addr, pw string) (*zip.App, orm.DB, *fakeSender) {
	t.Helper()
	app, db := newServer(t)
	seedApp(t, db, appOpts{platform: true, clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, codeSignin: true, orgChoice: "create"})
	seedOrg(t, db, "hanzo")
	if _, env := signupReq(t, app, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo", "password": pw, "email": addr,
	}); env["status"] != "ok" {
		t.Fatalf("signup failed: %v", env)
	}
	sent := &fakeSender{}
	bindSender(t, sent)
	return app, db, sent
}

// sentCode asks the send endpoint for a code to addr and returns the code the
// person would read.
func sentCode(t *testing.T, app *zip.App, sent *fakeSender, addr string) string {
	t.Helper()
	if status, env := sendCode(t, app, map[string]string{
		"dest": addr, "type": "email", "applicationId": "admin/hanzo-cloud",
	}); status != 200 || env["status"] != "ok" {
		t.Fatalf("send a code to %s: status=%d env=%v", addr, status, env)
	}
	if len(sent.sent) == 0 {
		t.Fatal("nothing was delivered")
	}
	return codeIn(t, sent.sent[len(sent.sent)-1].Body)
}

func TestFoundedAccountRecoversItsPasswordWithACode(t *testing.T) {
	const addr = "forgetful@example.com"
	app, _, sent := foundedAccount(t, addr, "correct horse battery staple")

	code := sentCode(t, app, sent, addr)
	status, env := putPassword(t, app, "", `{"organization":"hanzo","username":"`+addr+`",`+
		`"code":"`+code+`","password":"a brand new passphrase"}`)
	if status != 200 || env["status"] != "ok" {
		t.Fatalf("a self-service account could not recover its password: status=%d env=%v", status, env)
	}

	_, body := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": addr, "password": "a brand new passphrase",
		"application": "hanzo-cloud", "clientId": "hanzo-cloud",
		"redirectUri": testRedirect, "scope": "openid", "type": "code",
	}))
	if m := decode(t, body); m["status"] != "ok" {
		t.Fatalf("the new password does not sign in: %v", m)
	}
}

func TestFoundedAccountSignsInWithACode(t *testing.T) {
	const addr = "codey@example.com"
	app, _, sent := foundedAccount(t, addr, "correct horse battery staple")

	code := sentCode(t, app, sent, addr)
	_, body := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": addr, "code": code,
		"application": "hanzo-cloud", "clientId": "hanzo-cloud",
		"redirectUri": testRedirect, "scope": "openid", "type": "code",
	}))
	m := decode(t, body)
	if m["status"] != "ok" {
		t.Fatalf("a self-service account could not sign in with the code it was sent: %v", m)
	}
	if c, _ := m["data"].(string); c == "" {
		t.Fatal("no authorization code was minted")
	}
}

// An address is proven where IAM watched it receive a code. A signup that carries
// the code sent to its address records the address proven; a reset that spends a
// code sent to the account's address proves it too, and replaces the only
// password anybody holds in the same write. Everywhere else an address stays a
// claim — the federation broker will not link a social identity onto a row whose
// password was set by somebody who never proved the address.

func TestSignup_TheCodeSentToTheAddressProvesIt(t *testing.T) {
	sent := &fakeSender{}
	bindSender(t, sent)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, orgChoice: "create"})
	seedOrg(t, db, "hanzo")

	const addr = "proven@example.com"
	code := sentCode(t, app, sent, addr)
	if _, env := signupReq(t, app, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo",
		"password": "correct horse battery staple", "email": addr, "code": code,
	}); env["status"] != "ok" {
		t.Fatalf("signup with the code it was sent failed: %v", env)
	}
	u, err := store.GetSignupByEmail(tctx(), db, "hanzo", addr)
	if err != nil || u == nil {
		t.Fatalf("the account is missing: %v", err)
	}
	if !u.EmailVerified {
		t.Fatal("the code sent to the address did not prove it")
	}
}

func TestSignup_AWrongCodeCreatesNothing(t *testing.T) {
	sent := &fakeSender{}
	bindSender(t, sent)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, orgChoice: "create"})
	seedOrg(t, db, "hanzo")

	const addr = "guess@example.com"
	sentCode(t, app, sent, addr)
	_, env := signupReq(t, app, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo",
		"password": "correct horse battery staple", "email": addr, "code": "000000",
	})
	if msg, _ := env["msg"].(string); env["status"] != "error" || msg != "the code is incorrect or has expired" {
		t.Fatalf("a wrong code was not refused: %v", env)
	}
	if u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr); u != nil {
		t.Fatal("an account was created on a wrong code")
	}
	if org, _ := store.GetOrganizationByName(tctx(), db, "guess"); org != nil {
		t.Fatal("an org was founded on a wrong code")
	}
}

// Where the application can send a code, an address is proven or not taken. A
// signup that names an address and brings no code held it unproven for good: its
// owner could not register it ("email already exists"), could not bring a social
// sign-in onto it (an unproven password row is not adopted), and had no password
// for it.
func TestSignup_NoCodeTakesNoAddressItCouldProve(t *testing.T) {
	sent := &fakeSender{}
	bindSender(t, sent)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, codeSignin: true, orgChoice: "create"})
	seedOrg(t, db, "hanzo")

	const addr = "victim@example.com"
	_, env := signupRaw(t, app, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo",
		"password": "correct horse battery staple", "email": addr,
	})
	if msg, _ := env["msg"].(string); env["status"] != "error" || msg != "the code sent to the email address is required" {
		t.Fatalf("a signup with no code took an address it could have proven: %v", env)
	}
	if u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr); u != nil {
		t.Fatal("an account holds the address")
	}
	if len(sent.sent) != 0 {
		t.Fatalf("the refusal sent %d messages", len(sent.sent))
	}
}

// There is no way around the proof. An application that cannot send a code, a
// username with no address, and an address with no code are each refused, and none
// leaves an account behind.
func TestSignup_NoWayAroundTheProof(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, orgChoice: "create"}) // code sign-in off
	seedOrg(t, db, "hanzo")
	const pw = "correct horse battery staple"

	for what, form := range map[string]map[string]string{
		"a username alone":                {"username": "ghost", "password": pw},
		"an address and no code":          {"email": "ghost@example.com", "password": pw},
		"an address and a made-up code":   {"email": "ghost@example.com", "password": pw, "code": "123456"},
		"a throwaway address with a code": {"email": "ghost@mailinator.com", "password": pw, "code": "123456"},
	} {
		form["application"], form["organization"] = "hanzo-cloud", "hanzo"
		if status, env := signupRaw(t, app, form); env["status"] != "error" {
			t.Errorf("%s was accepted: %d %v", what, status, env)
		}
	}
	if us, _ := orm.TypedQuery[schema.User](db).GetAll(tctx()); len(us) != 0 {
		t.Fatalf("a refused signup left %d account(s)", len(us))
	}
}

// The first submit carries no code, and an address that already has an account
// is answered there: the person hears it before a code goes to that address.
func TestSignup_NoCodeHearsTheAddressIsTaken(t *testing.T) {
	sent := &fakeSender{}
	bindSender(t, sent)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true, codeSignin: true, orgChoice: "create"})
	seedOrg(t, db, "hanzo")
	seedUserInOrg(t, db, "hanzo", "ada", "ada@example.com", "correct horse battery staple")

	_, env := signupRaw(t, app, map[string]string{
		"application": "hanzo-cloud", "organization": "hanzo",
		"password": "correct horse battery staple", "email": "ada@example.com",
	})
	if msg, _ := env["msg"].(string); env["status"] != "error" || msg != "email already exists" {
		t.Fatalf("a taken address was not reported before the code: %v", env)
	}
	if len(sent.sent) != 0 {
		t.Fatalf("the refusal sent %d messages", len(sent.sent))
	}
}

func TestResetByCodeProvesTheAddress(t *testing.T) {
	const addr = "unproven@example.com"
	app, db, sent := foundedAccount(t, addr, "correct horse battery staple")

	// A signup proves its address now. The account this exercises is one made before
	// it did, which production still holds: an address nobody ever proved.
	if u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr); u != nil {
		u.EmailVerified = false
		if err := u.UpdateCtx(tctx()); err != nil {
			t.Fatal(err)
		}
	}
	if u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr); u == nil || u.EmailVerified {
		t.Fatalf("premise: an account made before addresses were proved is unproven, got %v", u)
	}
	code := sentCode(t, app, sent, addr)
	if status, env := putPassword(t, app, "", `{"organization":"hanzo","username":"`+addr+`",`+
		`"code":"`+code+`","password":"a brand new passphrase"}`); status != 200 || env["status"] != "ok" {
		t.Fatalf("reset failed: status=%d env=%v", status, env)
	}
	u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr)
	if u == nil || !u.EmailVerified {
		t.Fatalf("a reset by the code sent to the address did not prove it: %v", u)
	}
}
