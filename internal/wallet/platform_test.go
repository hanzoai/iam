// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"hanzo.ai/orm"
	wc "lux.network/connect/go/walletconnect"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
)

const (
	portalPage = "https://portal.acme.example"
	portalBack = portalPage + "/callback"
	ourPage    = "https://app.hanzo.example"
	ourBack    = ourPage + "/callback"
	verifier   = "a-verifier-of-at-least-forty-three-characters-long-ok"
)

// askers is an application of an organization's, another, and one of the platform's.
func askers(t *testing.T) (app *zip.App, db orm.DB, portal, files, ours *schema.Application) {
	t.Helper()
	db = openTestDB(t)
	lastDB = db
	app = zip.New(zip.Config{AppName: "iam-wallet-askers-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	oidc.Route(app.Group(""), db) // where what is still owed is given
	Route(app.Group(""), db)
	seedCert(t, db)
	portal = seed(t, db, opts{name: "acme-portal", org: "acme", signup: true, foreign: true, redirects: []string{"http://127.0.0.1/callback", portalBack}})
	more := func(name, back string, foreign bool) *schema.Application {
		a := orm.New[schema.Application](db)
		a.Owner, a.Name, a.ClientId, a.Organization = "admin", name, name, "acme"
		a.EnableSignUp, a.Platform, a.RedirectUris = true, !foreign, []string{back}
		a.SetId("admin/" + name)
		if err := a.CreateCtx(tctx()); err != nil {
			t.Fatal(err)
		}
		return a
	}
	return app, db, portal, more("acme-files", "https://files.acme.example/callback", true), more("hanzo-app", ourBack, false)
}

type outcome struct {
	env     map[string]any
	session bool
	held    string
}

func (o outcome) ok() bool { return o.env["status"] == "ok" }

// redeem posts the proof of a signed challenge through a, from the page at origin, adding
// or replacing what more says.
func redeem(t *testing.T, app *zip.App, a *schema.Application, origin, msg, sig string, more map[string]any) outcome {
	t.Helper()
	f := body(a, wc.ChainEVM, addr, msg, sig)
	f["type"], f["redirectUri"], f["scope"] = "code", a.RedirectUris[len(a.RedirectUris)-1], "openid"
	f["codeChallenge"], f["codeChallengeMethod"] = pkce.Challenge(verifier), "S256"
	for k, v := range more {
		f[k] = v
	}
	return send(t, app, PathVerify, origin, "", proved(t, app, a, f))
}

func send(t *testing.T, app *zip.App, path, origin, cookie string, f map[string]any) outcome {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(string(b)))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := testhttp.Do(app, req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	o := outcome{env: map[string]any{}}
	if err := json.Unmarshal(raw, &o.env); err != nil {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	for _, ck := range resp.Cookies() {
		if ck.Value == "" {
			continue
		}
		if ck.Name == sessions.CookieName {
			o.session = true
		} else {
			o.held = ck.Name + "=" + ck.Value
		}
	}
	return o
}

// ask is the challenge a's page at origin is given; a nil a names no application.
func ask(t *testing.T, app *zip.App, a *schema.Application, origin string) wc.LoginChallenge {
	t.Helper()
	q, hdr := "chain=evm&address="+addr, map[string]string{}
	if a != nil {
		q += "&clientId=" + a.ClientId
	}
	if origin != "" {
		hdr["Origin"] = origin
	}
	return mintAt(t, app, q, hdr)
}

// A signature given through an application that is not the platform's signs its holder in
// to that application. Whoever passes it on holds the answer, and gets no session at IAM
// for it, on whichever page it says it was signed.
func TestVerify_ThroughSomebodyElsesApplicationOpensNoSession(t *testing.T) {
	app, db, portal, files, ours := askers(t)
	stamped := false // looked at once, before any sign-in through the platform's
	for _, c := range []struct {
		what   string
		a      *schema.Application
		origin string
		opens  bool
	}{
		{"an organization's page", portal, portalPage, false},
		{"a request that names no page, which reads as IAM's own", portal, "", false},
		{"IAM's own page, for an organization's application", portal, "https://" + host, false},
		{"a product's page", files, "https://files.acme.example", false},
		{"the platform's page", ours, ourPage, true},
		{"IAM's own page, for the platform's application", ours, "", true},
	} {
		msg, sig := signWith(t, signer(t), ask(t, app, c.a, c.origin), wc.ChainEVM, addr)
		o := redeem(t, app, c.a, c.origin, msg, sig, nil)
		if data, _ := o.env["data"].(string); !o.ok() || data == "" {
			t.Fatalf("%s: the sign-in itself: %v", c.what, o.env)
		}
		if o.session != c.opens {
			t.Errorf("%s: a session at IAM: %v, want %v", c.what, o.session, c.opens)
		}
		if c.opens {
			continue
		}
		if !stamped {
			stamped = true
			if u := users(t, db)[0]; u.LastSigninTime == "" {
				t.Errorf("%s: the sign-in is not on the account", c.what)
			}
		}
		// A sign-in to IAM itself is not something it can ask for.
		msg, sig = signWith(t, signer(t), ask(t, app, c.a, c.origin), wc.ChainEVM, addr)
		if o := redeem(t, app, c.a, c.origin, msg, sig, map[string]any{"type": "login"}); o.ok() || o.session {
			t.Errorf("%s: a bare sign-in: %v", c.what, o.env)
		}
	}
}

// The flaw: a server asks for a challenge without saying which page it is for, so the
// challenge names IAM's own site, has a person sign it on a page of its own, and spends it
// as one of the platform's applications. The challenge now belongs to the application that
// asked, and the statement the person signs says so.
func TestVerify_AChallengeIsForTheApplicationThatAsked(t *testing.T) {
	app, db, portal, files, ours := askers(t)
	spend := func(ch wc.LoginChallenge, as *schema.Application) outcome {
		t.Helper()
		msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
		return redeem(t, app, as, "", msg, sig, nil)
	}
	for _, c := range []struct {
		what      string
		asked, as *schema.Application
		takes     bool
	}{
		{"an organization's, spent as the platform's", portal, ours, false},
		{"an organization's, spent as another's", portal, files, false},
		{"the platform's, spent as an organization's", ours, portal, false},
		{"nobody's, spent as an organization's", nil, portal, false},
		{"an organization's own", portal, portal, true},
		{"the platform's own", ours, ours, true},
		{"nobody's, spent as the platform's", nil, ours, true},
	} {
		ch := ask(t, app, c.asked, "")
		if ch.Domain != host {
			t.Fatalf("premise: the challenge names %q", ch.Domain)
		}
		o := spend(ch, c.as)
		if o.ok() != c.takes || !c.takes && (o.session || o.env["code"] != CodeChallengeInvalid) {
			t.Errorf("%s: %v, session %v", c.what, o.env, o.session)
		}
		if again := spend(ch, c.as); again.ok() {
			t.Errorf("%s: spent twice", c.what)
		}
		if !c.takes { // nor is it left for the application it was asked for
			if a := c.asked; a != nil && spend(ch, a).ok() {
				t.Errorf("%s: refused, and still good", c.what)
			}
		}
	}

	// What the wallet shows. The origin is the one the application registered, never a
	// name it gave itself, and the loopback address it registers besides is not it.
	portal.DisplayName = "Hanzo"
	if err := portal.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	said := *ask(t, app, portal, "").Statement
	if !strings.Contains(said, portalPage+",") || !strings.Contains(said, `"acme"`) || strings.Contains(said, "Hanzo") {
		t.Errorf("the statement: %q", said)
	}
	if said := *ask(t, app, ours, "").Statement; said != statement {
		t.Errorf("the platform's statement: %q", said)
	}
	native := &schema.Application{ClientId: "acme-phone", Organization: "acme", RedirectUris: []string{"com.acme.phone:/callback"}}
	if said := says(native); !strings.Contains(said, `"acme-phone"`) {
		t.Errorf("an application with no web origin: %q", said)
	}

	// And it is what has to be signed: changed, or left out, the signature is refused.
	other, none := "Sign in to Hanzo.", ""
	for _, c := range []struct {
		what  string
		a     *schema.Application
		said  *string
		takes bool
	}{
		{"an organization's, reworded", portal, &other, false},
		{"an organization's, left out", portal, &none, false},
		{"the platform's, reworded", ours, &other, false},
		{"the platform's, left out", ours, &none, true},
	} {
		ch := ask(t, app, c.a, "")
		ch.Statement = c.said
		if o := spend(ch, c.a); o.ok() != c.takes {
			t.Errorf("%s: %v", c.what, o.env)
		}
	}
	if n := len(users(t, db)); n != 1 {
		t.Errorf("%d accounts, want 1", n)
	}
}

// What the account owes on the way: a second factor is given where the sign-in began and
// finishes there. Setting the account up is not, for whoever holds that step holds it.
func TestVerify_WhatTheAccountOwesThroughSomebodyElsesApplication(t *testing.T) {
	app, db, portal, _, ours := askers(t)
	sign := func(a *schema.Application) outcome {
		t.Helper()
		msg, sig := signWith(t, signer(t), ask(t, app, a, ""), wc.ChainEVM, addr)
		return redeem(t, app, a, "", msg, sig, nil)
	}
	if o := sign(portal); !o.ok() {
		t.Fatalf("the first sign-in: %v", o.env)
	}
	account := func(f func(*schema.User)) {
		t.Helper()
		u, err := orm.Get[schema.User](db, users(t, db)[0].Key().Encode())
		if err != nil {
			t.Fatal(err)
		}
		f(u)
		if err := u.UpdateCtx(tctx()); err != nil {
			t.Fatal(err)
		}
	}

	account(func(u *schema.User) { u.NeedUpdatePassword = true })
	if o := sign(portal); o.ok() || o.held != "" || o.env["code"] != oidc.CodeLoginRequired {
		t.Errorf("it was handed the step that sets the password: %v, held %v", o.env, o.held != "")
	}
	if o := sign(ours); o.env["data"] != oidc.NeedUpdatePassword {
		t.Errorf("the platform's: %v", o.env)
	}

	const secret = "JBSWY3DPEHPK3PXP"
	account(func(u *schema.User) {
		u.NeedUpdatePassword, u.TotpSecret, u.PreferredMfaType = false, secret, "app"
	})
	o := sign(portal)
	if o.env["data"] != oidc.NextMfa || o.held == "" || o.session {
		t.Fatalf("held: %v, session %v", o.env, o.session)
	}
	finish := func(a *schema.Application) outcome {
		t.Helper()
		return send(t, app, oidc.PathLogin, "", o.held, map[string]any{"type": "code", "clientId": a.ClientId, "redirectUri": a.RedirectUris[len(a.RedirectUris)-1],
			"scope": "openid", "mfaType": "app", "passcode": passcode(t, secret), "codeChallenge": pkce.Challenge(verifier), "codeChallengeMethod": "S256"})
	}
	if o := finish(ours); o.ok() || o.session {
		t.Errorf("finished through the platform's: %v, session %v", o.env, o.session)
	}
	if o := finish(portal); !o.ok() || o.session {
		t.Errorf("finished where it began: %v, session %v", o.env, o.session)
	}
}

func passcode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return code
}
