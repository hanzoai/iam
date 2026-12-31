// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/url"
	"strings"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// /v1/iam/signin turns an authorization code into a session at IAM, which is the person
// everywhere. A code is handed to the application it was issued to, so which
// application that was is the whole question.

const (
	signinVerifier = "a-verifier-of-at-least-forty-three-characters-long-ok"
	acmeRedirect   = "https://portal.acme.example/callback"
)

// acmePortal is an application as acme's own admin registers one, with alice, who lives
// in acme, and kim, who lives elsewhere and is a guest of it.
func acmePortal(t *testing.T) (*zip.App, orm.DB, *schema.Application) {
	t.Helper()
	app, db := newServer(t)
	seedMLDSACert(t, db, "cert-platform") // what IAM's own sessions are sealed with
	seedOrg(t, db, "acme")
	seedOrg(t, db, "people")
	seedUserInOrg(t, db, "acme", "alice", "alice@acme.example", "pw")
	seedUserInOrg(t, db, "people", "kim", "kim@people.example", "pw")
	if _, err := store.EnsureMembership(tctx(), db, "people/kim", "acme", store.RoleMember); err != nil {
		t.Fatal(err)
	}
	a := orm.New[schema.Application](db)
	a.Owner, a.Organization, a.Name, a.ClientId = "acme", "acme", "acme-portal", "acme-portal"
	a.EnablePassword, a.EnableSigninSession, a.RedirectUris = true, true, []string{acmeRedirect}
	a.SetId("acme/acme-portal")
	if err := a.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	return app, db, a
}

// sessionsOf is how many browsers IAM holds signed in as owner/name.
func sessionsOf(t *testing.T, db orm.DB, owner, name string) int {
	t.Helper()
	rows, err := orm.TypedQuery[schema.Session](db).Filter("Owner=", owner).Filter("Name=", name).GetAll(tctx())
	if err != nil && !orm.IsNotFound(err) {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		n += len(r.SessionId)
	}
	return n
}

// The takeover: a person signs in to an organization's own application, the application is
// handed their code as it should be, and spends it here on being them. It chose the
// PKCE challenge itself, so proving it proves nothing.
func TestSignin_AnOrganizationsApplicationDoesNotBecomeItsUsers(t *testing.T) {
	app, db, portal := acmePortal(t)
	proof := url.Values{"client_id": {"acme-portal"}, "redirect_uri": {acmeRedirect}, "code_verifier": {signinVerifier}}
	alice := func() string {
		t.Helper()
		code, resp, body := loginForCode(t, app, map[string]string{
			"organization": "acme", "username": "alice", "password": "pw", "clientId": "acme-portal", "redirectUri": acmeRedirect,
			"scope": "openid", "codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"})
		if code == "" {
			t.Fatalf("alice signs in to the application: %d %s", resp.StatusCode, body)
		}
		return code
	}
	// A guest's, however the application came by it.
	kim := func() string {
		t.Helper()
		row, err := MintCode(portal, "people/kim", "openid", pkce.Challenge(signinVerifier), "S256", "", nowFunc())
		if err != nil {
			t.Fatal(err)
		}
		row.RedirectUri = acmeRedirect
		if err := store.PersistToken(tctx(), db, row); err != nil {
			t.Fatal(err)
		}
		return row.Code
	}
	for _, c := range []struct {
		who, owner, name string
		code             func() string
	}{{"a person of the organization", "acme", "alice", alice}, {"a guest", "people", "kim", kim}} {
		for how, with := range map[string]url.Values{"the code alone": {}, "everything a redemption shows": proof} {
			code := c.code()
			before := sessionsOf(t, db, c.owner, c.name)
			resp, body := do(t, app, formReq("POST", PathSignin+"?code="+url.QueryEscape(code), with))
			if m := decode(t, body); m["status"] != "error" || m["data"] != nil && m["data"] != "" {
				t.Errorf("%s, %s: answered %d %s", c.who, how, resp.StatusCode, body)
			}
			if set := resp.Header.Get("Set-Cookie"); strings.Contains(set, sessions.CookieName) {
				t.Errorf("%s, %s: the application holds their session", c.who, how)
			}
			if after := sessionsOf(t, db, c.owner, c.name); after != before {
				t.Errorf("%s, %s: IAM holds %d sessions, %d before", c.who, how, after, before)
			}
			// A code shown here is a code in the wrong hands or the wrong place: it is spent.
			row, err := store.GetTokenByCode(tctx(), db, code)
			if err != nil || row != nil && !row.CodeIsUsed {
				t.Errorf("%s, %s: the refused code is still good (%v)", c.who, how, err)
			}
		}
	}
}

// One of the platform's own applications opens a session with a code by showing what the
// token endpoint takes for it. Whatever is missing or wrong, it does not, and the code is
// spent.
func TestSignin_ThePlatformsApplicationProvesTheCode(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "console", redirectURIs: []string{testRedirect}, platform: true})
	seedApp(t, db, appOpts{clientID: "backend", secret: "s3cret", redirectURIs: []string{testRedirect}, platform: true})
	seedApp(t, db, appOpts{clientID: "product", redirectURIs: []string{testRedirect}}) // filed under admin, and not the platform's
	seedUserInOrg(t, db, "hanzo", "alice", "alice@hanzo.example", "pw")
	with := func(over map[string]string) url.Values {
		v := url.Values{"client_id": {"console"}, "redirect_uri": {testRedirect}, "code_verifier": {signinVerifier}}
		for k, s := range over {
			if v.Del(k); s != "" {
				v.Set(k, s)
			}
		}
		return v
	}
	for _, c := range []struct {
		what, client string
		challenge    bool
		proof        url.Values
		opens        bool
	}{
		{"everything", "console", true, with(nil), true},
		{"a confidential client with its secret", "backend", false, with(map[string]string{"client_id": "backend", "client_secret": "s3cret", "code_verifier": ""}), true},
		{"the code alone", "console", true, url.Values{}, false},
		{"no verifier", "console", true, with(map[string]string{"code_verifier": ""}), false},
		{"another verifier", "console", true, with(map[string]string{"code_verifier": strings.Repeat("x", 50)}), false},
		{"another client", "console", true, with(map[string]string{"client_id": "backend"}), false},
		{"no address", "console", true, with(map[string]string{"redirect_uri": ""}), false},
		{"another address", "console", true, with(map[string]string{"redirect_uri": testRedirect + "/x"}), false},
		{"a confidential client without its secret", "backend", false, with(map[string]string{"client_id": "backend", "code_verifier": ""}), false},
		{"a wrong secret", "backend", true, with(map[string]string{"client_id": "backend", "client_secret": "guess"}), false},
		{"an application of a product, filed under admin", "product", true, with(map[string]string{"client_id": "product"}), false},
	} {
		f := map[string]string{"organization": "hanzo", "username": "alice", "password": "pw", "clientId": c.client,
			"redirectUri": testRedirect, "scope": "openid"}
		if c.challenge {
			f["codeChallenge"], f["codeChallengeMethod"] = pkce.Challenge(signinVerifier), "S256"
		}
		code, resp, body := loginForCode(t, app, f)
		if code == "" {
			t.Fatalf("%s: no code: %d %s", c.what, resp.StatusCode, body)
		}
		resp, body = do(t, app, formReq("POST", PathSignin+"?code="+url.QueryEscape(code), c.proof))
		set := strings.Contains(resp.Header.Get("Set-Cookie"), sessions.CookieName)
		if ok := decode(t, body)["status"] == "ok"; ok != c.opens || set != c.opens {
			t.Errorf("%s: opened %v, cookie %v, want %v", c.what, ok, set, c.opens)
		}
		if row, err := store.GetTokenByCode(tctx(), db, code); err != nil || row != nil && !row.CodeIsUsed {
			t.Errorf("%s: the code is still good (%v)", c.what, err)
		}
	}
}

// A device's code is no authorization code, approved or not: whoever started the device
// flow holds it, and is owed tokens for that device and never the person's session.
func TestSignin_ADeviceCodeOpensNoSession(t *testing.T) {
	app, db := newServer(t)
	seedDeviceApp(t, db, "hanzo-cli")
	a, err := orm.Get[schema.Application](db, "admin/hanzo-cli")
	if err != nil {
		t.Fatal(err)
	}
	a.Platform = true
	if err := a.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	_, da := requestDevice(t, app, "hanzo-cli", "openid")
	if m := approveAs(t, app, "hanzo", "alice", da["user_code"].(string)); m["status"] != "ok" {
		t.Fatalf("approve: %v", m)
	}
	device := da["device_code"].(string)
	resp, body := do(t, app, formReq("POST", PathSignin+"?code="+url.QueryEscape(device), url.Values{"client_id": {"hanzo-cli"}}))
	if decode(t, body)["status"] != "error" || strings.Contains(resp.Header.Get("Set-Cookie"), sessions.CookieName) {
		t.Fatalf("a session for a device code: %d %s", resp.StatusCode, body)
	}
	// The device it is for still gets its tokens.
	if resp, m := pollDevice(t, app, "hanzo-cli", device); resp.StatusCode != 200 || m["access_token"] == nil {
		t.Errorf("the device flow: %d %v", resp.StatusCode, m["error"])
	}
}

// How people sign in to what we make, each the way its source does it today. None of
// them exchanges a code here.
func TestSignIn_EveryFirstPartyFlowStillWorks(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", redirectURIs: []string{testRedirect}, platform: true, grants: []string{"authorization_code", "refresh_token"}})
	seedApp(t, db, appOpts{clientID: "hanzo-cli", redirectURIs: []string{"http://127.0.0.1/callback"}, platform: true, grants: []string{"authorization_code", "refresh_token"}})
	seedOrg(t, db, "dds")
	seedUserInOrg(t, db, "hanzo", "alice", "alice@hanzo.example", "pw")
	seedUserInOrg(t, db, "dds", "dora", "dora@dds.example", "pw")
	dds := orm.New[schema.Application](db)
	dds.Owner, dds.Organization, dds.Name, dds.ClientId, dds.Cert = "dds", "dds", "dds-web", "dds-web", "cert-hanzo-console"
	dds.EnablePassword, dds.EnableSigninSession, dds.RedirectUris = true, true, []string{"https://dds.example/auth/callback"}
	dds.SetId("dds/dds-web")
	if err := dds.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}

	// IAM's own page: the password is posted to IAM, which opens its session there.
	resp, body := do(t, app, formReq("POST", PathLogin, url.Values{"organization": {"hanzo"}, "application": {"hanzo-console"},
		"username": {"alice"}, "password": {"pw"}, "type": {"login"}}))
	if decode(t, body)["status"] != "ok" || !strings.Contains(resp.Header.Get("Set-Cookie"), sessions.CookieName) {
		t.Errorf("IAM's page: %d", resp.StatusCode)
	}
	cookie := cookieKV(resp.Header.Get("Set-Cookie"))

	// The rest take a code with PKCE to the token endpoint.
	for _, c := range []struct{ who, org, name, client, redirect string }{
		{"the console and every @hanzo/iam client", "hanzo", "alice", "hanzo-console", testRedirect},
		{"the CLI's browser flow, on a port of its own", "hanzo", "alice", "hanzo-cli", "http://127.0.0.1:51234/callback"},
		{"DDS, an organization's own application a SuperAdmin let sign", "dds", "dora", "dds-web", "https://dds.example/auth/callback"},
	} {
		code, resp, body := loginForCode(t, app, map[string]string{"organization": c.org, "username": c.name, "password": "pw",
			"clientId": c.client, "redirectUri": c.redirect, "scope": "openid",
			"codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"})
		if code == "" {
			t.Errorf("%s: no code: %d %s", c.who, resp.StatusCode, body)
			continue
		}
		resp, tok := exchangeCode(t, app, url.Values{"code": {code}, "client_id": {c.client}, "redirect_uri": {c.redirect}, "code_verifier": {signinVerifier}})
		if resp.StatusCode != 200 || tok["access_token"] == nil {
			t.Errorf("%s: %d %v", c.who, resp.StatusCode, tok["error_description"])
		}
	}

	// Already signed in to IAM: no page, the same exchange.
	q := url.Values{"response_type": {"code"}, "client_id": {"hanzo-console"}, "redirect_uri": {testRedirect}, "scope": {"openid"}, "state": {"s"},
		"prompt": {"none"}, "code_challenge": {pkce.Challenge(signinVerifier)}, "code_challenge_method": {"S256"}}
	req := navigate(formReqNoBody("GET", PathAuthorize+"?"+q.Encode()))
	req.Header.Set("Cookie", cookie)
	resp, _ = do(t, app, req)
	at, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || at.Query().Get("code") == "" {
		t.Fatalf("a second application while signed in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, tok := exchangeCode(t, app, url.Values{"code": {at.Query().Get("code")}, "client_id": {"hanzo-console"}, "redirect_uri": {testRedirect}, "code_verifier": {signinVerifier}})
	if resp.StatusCode != 200 || tok["access_token"] == nil {
		t.Errorf("a second application while signed in: %d %v", resp.StatusCode, tok["error_description"])
	}
}

// A sign-in mail carries the code that signs its reader in, and its link hands that code
// to the page it opens. That page is the platform's, or there is no link: an
// organization's page would hold what signs its reader in anywhere.
func TestSigninMail_OpensThePlatformsPagesOnly(t *testing.T) {
	app, db, _ := acmePortal(t)
	seedApp(t, db, appOpts{clientID: "console", redirectURIs: []string{testRedirect}, platform: true, codeSignin: true})
	portal, err := orm.Get[schema.Application](db, "acme/acme-portal")
	if err != nil {
		t.Fatal(err)
	}
	portal.EnableCodeSignin = true
	if err := portal.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	seedOrg(t, db, "hanzo")
	seedUserInOrg(t, db, "hanzo", "bob", "bob@hanzo.example", "pw")
	sent := &fakeSender{}
	bindSender(t, sent)
	for _, c := range []struct {
		application, origin, dest string
		link                      bool
	}{
		{"acme/acme-portal", "https://portal.acme.example", "alice@acme.example", false},
		{"admin/console", "https://app.example", "bob@hanzo.example", true},
	} {
		req := multipartReq(PathVerificationCodes, map[string]string{"dest": c.dest, "type": "email", "applicationId": c.application})
		req.Header.Set("Origin", c.origin)
		if resp, body := do(t, app, req); resp.StatusCode != 200 || decode(t, body)["status"] != "ok" {
			t.Fatalf("%s: %d %s", c.application, resp.StatusCode, body)
		}
		m := sent.sent[len(sent.sent)-1]
		if got := strings.Contains(m.Body+m.HTML, "#code="); got != c.link {
			t.Errorf("%s: mailed a link that carries the code: %v, want %v", c.application, got, c.link)
		}
		if sent.newest(t) == "" {
			t.Errorf("%s: the mail has no code", c.application)
		}
	}
}
