// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
)

// A page or a server that is not the platform's and passes on what a person typed there
// holds the answer. What IAM answers it with is a sign-in to its own application.

// theirs are two applications that are not the platform's: one acme's admin registered,
// and one filed for acme's product by the platform, as any product's is.
var theirs = []string{"acme-portal", "acme-files"}

type relay struct {
	app  *zip.App
	db   orm.DB
	sent *fakeSender
}

// throughAcme is alice of acme, the two applications above, and "acme-console" of the
// platform's own, all with sign-in by code and sign-up on.
func throughAcme(t *testing.T) *relay {
	t.Helper()
	app, db, portal := acmePortal(t)
	portal.EnableCodeSignin, portal.EnableSignUp = true, true
	if err := portal.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	for id, ours := range map[string]bool{"acme-files": false, "acme-console": true} {
		a := seedApp(t, db, appOpts{clientID: id, redirectURIs: []string{acmeRedirect}, platform: ours, codeSignin: true, signup: true, refreshHours: 24, grants: []string{"authorization_code", "refresh_token"}})
		a.Organization = "acme"
		if err := a.UpdateCtx(tctx()); err != nil {
			t.Fatal(err)
		}
	}
	x := &relay{app: app, db: db, sent: &fakeSender{}}
	bindSender(t, x.sent)
	return x
}

// reply is what a sign-in post came back with.
type reply struct {
	env     map[string]any
	cookies []*http.Cookie
}

func (a reply) ok() bool      { return a.env["status"] == "ok" }
func (a reply) data() string  { s, _ := a.env["data"].(string); return s }
func (a reply) session() bool { return a.cookie(sessions.CookieName) != "" }
func (a reply) cookie(name string) string {
	for _, ck := range a.cookies {
		if ck.Name == name && ck.Value != "" {
			return ck.Name + "=" + ck.Value
		}
	}
	return ""
}

// post signs alice in with what f adds to or takes from ("") an ordinary code request.
func (x *relay) post(t *testing.T, client string, f map[string]string, cookie string) reply {
	t.Helper()
	full := map[string]string{"organization": "acme", "username": "alice@acme.example", "type": "code", "clientId": client,
		"redirectUri": acmeRedirect, "scope": "openid", "codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"}
	for k, v := range f {
		if full[k] = v; v == "" {
			delete(full, k)
		}
	}
	req := fromPage(jsonReq("POST", PathLogin, full))
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, body := do(t, x.app, req)
	return reply{decode(t, body), resp.Cookies()}
}

// code has IAM send alice a code asked for through application.
func (x *relay) code(t *testing.T, application, dest string) string {
	t.Helper()
	if st, m := sendCode(t, x.app, map[string]string{"dest": dest, "type": "email", "applicationId": application}); st != 200 || m["status"] != "ok" {
		t.Fatalf("send through %s: %d %v", application, st, m)
	}
	return x.sent.newest(t)
}

// id is how an application is named to the code sender.
func id(client string) string {
	if client == "acme-portal" {
		return "acme/acme-portal"
	}
	return "admin/" + client
}

func (x *relay) redeem(t *testing.T, client, code string) map[string]any {
	t.Helper()
	resp, m := exchangeCode(t, x.app, url.Values{"code": {code}, "client_id": {client}, "redirect_uri": {acmeRedirect}, "code_verifier": {signinVerifier}})
	if resp.StatusCode != 200 {
		t.Fatalf("redeem through %s: %d %v", client, resp.StatusCode, m)
	}
	return m
}

// The flaw: a password or a code passed on by an application that is not the platform's
// was answered with a session at IAM, which is the person everywhere.
func TestLogin_ThroughSomebodyElsesApplicationOpensNoSession(t *testing.T) {
	x := throughAcme(t)
	for _, client := range theirs {
		for what, f := range map[string]map[string]string{
			"a password": {"password": "pw"},
			"a code":     {"code": x.code(t, id(client), "alice@acme.example")},
		} {
			a := x.post(t, client, f, "")
			if !a.ok() || a.data() == "" {
				t.Errorf("%s through %s does not sign in to it: %v", what, client, a.env)
			}
			if a.session() || sessionsOf(t, x.db, "acme", "alice") != 0 {
				t.Errorf("%s through %s opened a session at IAM", what, client)
			}
			if client == "acme-files" {
				if tok := x.redeem(t, client, a.data()); tok["access_token"] == nil {
					t.Errorf("%s: its own exchange: %v", what, tok)
				}
			}
		}
		// A bare sign-in is one to IAM, and a device approved is signed in as her.
		for _, typ := range []string{"login", "device", "token", ""} {
			if a := x.post(t, client, map[string]string{"password": "pw", "type": typ, "userCode": "ABCD-EFGH"}, ""); a.ok() || a.session() {
				t.Errorf("type %q through %s: %v", typ, client, a.env)
			}
		}
	}
	if u := userRowIn(t, x.db, "acme", "alice"); u.LastSigninTime == "" {
		t.Error("the sign-ins are not on her account")
	}
	// The controls: the platform's application, and IAM's own page, which names none.
	if a := x.post(t, "acme-console", map[string]string{"password": "pw"}, ""); !a.ok() || !a.session() {
		t.Errorf("the platform's application: %v, session %v", a.env, a.session())
	}
	if a := x.post(t, "acme-console", map[string]string{"code": x.code(t, "admin/acme-console", "alice@acme.example")}, ""); !a.ok() || !a.session() {
		t.Errorf("the platform's application, by code: %v, session %v", a.env, a.session())
	}
	if a := x.post(t, "", map[string]string{"password": "pw", "type": "login", "clientId": ""}, ""); !a.ok() || !a.session() {
		t.Errorf("IAM's own page: %v, session %v", a.env, a.session())
	}
}

// A device approved with a code asked for through somebody's application would be signed
// in as the person, for the platform's own CLI.
func TestLogin_ThroughSomebodyElsesApplicationApprovesNoDevice(t *testing.T) {
	x := throughAcme(t)
	cli := seedApp(t, x.db, appOpts{clientID: "acme-cli", platform: true, grants: deviceGrants})
	cli.Organization = "acme"
	if err := cli.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	for _, client := range theirs {
		_, dev := requestDevice(t, x.app, "acme-cli", "openid")
		userCode, _ := dev["user_code"].(string)
		if a := x.post(t, client, map[string]string{"password": "pw", "type": "device", "userCode": userCode}, ""); a.ok() {
			t.Errorf("approved through %s", client)
		}
		if a := x.post(t, "acme-console", map[string]string{"password": "pw", "type": "device", "userCode": userCode}, ""); !a.ok() {
			t.Errorf("the control, through the platform's: %v", a.env)
		}
	}
}

// A code asked for through one application signs in there and is refused everywhere else:
// at IAM, at the platform's, at another of the same organization's, and as a password
// reset, which would be the account.
func TestCode_IsGoodOnlyWhereItWasAskedFor(t *testing.T) {
	x := throughAcme(t)
	for i, client := range theirs {
		code := x.code(t, id(client), "alice@acme.example")
		for _, other := range []string{"acme-console", theirs[1-i]} {
			if a := x.post(t, other, map[string]string{"code": code}, ""); a.ok() || a.session() {
				t.Errorf("a code of %s signed in to %s", client, other)
			}
		}
		if a := x.post(t, "acme-console", map[string]string{"code": code, "type": "login"}, ""); a.ok() || a.session() {
			t.Errorf("a code of %s signed in to IAM", client)
		}
		if m := x.reset(t, code); m["status"] == "ok" {
			t.Errorf("a code of %s set a new password", client)
		}
		if a := x.post(t, client, map[string]string{"code": code}, ""); !a.ok() {
			t.Errorf("a code of %s does not sign in to it: %v", client, a.env)
		}
	}
}

func (x *relay) reset(t *testing.T, code string) map[string]any {
	t.Helper()
	_, body := do(t, x.app, jsonReq("PUT", PathPassword, map[string]string{
		"organization": "acme", "username": "alice@acme.example", "code": code, "password": invitePassword}))
	return decode(t, body)
}

// A code asked for to set a password does that, whichever application's page asked, and
// signs nobody in. Its mail says so, which is what a person it is asked from can go by.
func TestCode_AskedForToSetAPasswordOnlyDoesThat(t *testing.T) {
	for _, client := range append([]string{"acme-console"}, theirs...) {
		x := throughAcme(t)
		if st, m := sendCode(t, x.app, map[string]string{"dest": "alice@acme.example", "type": "email", "applicationId": id(client), "method": "forget"}); st != 200 || m["status"] != "ok" {
			t.Fatalf("send: %d %v", st, m)
		}
		mail := x.sent.sent[len(x.sent.sent)-1]
		if !strings.Contains(mail.Body, "set a new password") || !strings.Contains(mail.Subject, "password") {
			t.Errorf("the mail does not say what it is for: %q, %q", mail.Subject, mail.Body)
		}
		code := x.sent.newest(t)
		for _, at := range append([]string{"acme-console"}, theirs...) {
			if a := x.post(t, at, map[string]string{"code": code}, ""); a.ok() || a.session() {
				t.Errorf("asked for through %s, it signed in to %s", client, at)
			}
		}
		if m := x.reset(t, code); m["status"] != "ok" {
			t.Errorf("asked for through %s, it does not set a password: %v", client, m)
		}
		if a := x.post(t, client, map[string]string{"password": invitePassword}, ""); !a.ok() {
			t.Errorf("the new password: %v", a.env)
		}
		if m := x.reset(t, code); m["status"] == "ok" {
			t.Error("the code was spent twice")
		}
	}
}

// Sign-up through such an application, both ways there are: with a password (POST
// /v1/iam/signup), and by code alone.
func TestSignup_ThroughSomebodyElsesApplicationOpensNoSession(t *testing.T) {
	x := throughAcme(t)
	for i, client := range theirs {
		address := []string{"new@portal.example", "new@files.example"}[i]
		form := map[string]string{"application": client, "clientId": client, "organization": "acme", "email": address, "password": invitePassword,
			"code": x.code(t, id(client), address)}
		req := jsonReq("POST", PathSignup+"?clientId="+client, form)
		resp, body := do(t, x.app, req)
		if m := decode(t, body); m["status"] != "ok" || strings.Contains(resp.Header.Get("Set-Cookie"), sessions.CookieName+"=") {
			t.Errorf("sign-up through %s: %v", client, m)
		}
		if a := x.post(t, client, map[string]string{"username": address, "password": invitePassword}, ""); !a.ok() || a.session() {
			t.Errorf("then the sign-in: %v, session %v", a.env, a.session())
		}

		address = "code-" + address
		by := map[string]string{"username": address, "code": x.code(t, id(client), address)}
		if a := x.post(t, client, by, ""); a.data() != SignupRequired {
			t.Fatalf("by code through %s: %v", client, a.env)
		}
		by["create"], by["terms"], by["aup"] = "true", "2026-01-01", "2026-01-01"
		if a := x.createByCode(t, client, by); !a.ok() || a.session() {
			t.Errorf("an account made by code through %s: %v, session %v", client, a.env, a.session())
		}
	}
	// Nor does a code of one make an account through the platform's.
	code := x.code(t, "acme/acme-portal", "eve@acme.example")
	if a := x.post(t, "acme-console", map[string]string{"username": "eve@acme.example", "code": code}, ""); a.ok() {
		t.Errorf("a code of acme-portal proved an address to the platform's application: %v", a.env)
	}
}

func (x *relay) createByCode(t *testing.T, client string, f map[string]string) reply {
	t.Helper()
	resp, body := do(t, x.app, jsonReq("POST", PathLogin, map[string]any{"organization": "acme", "username": f["username"], "code": f["code"],
		"create": true, "terms": f["terms"], "aup": f["aup"], "type": "code", "clientId": client, "redirectUri": acmeRedirect, "scope": "openid",
		"codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"}))
	return reply{decode(t, body), resp.Cookies()}
}

// An address is added with a code asked for through the application it will sign in at.
func TestAddress_TakesTheCodeOfItsOwnApplication(t *testing.T) {
	x := throughAcme(t)
	home := x.post(t, "acme-console", map[string]string{"password": "pw"}, "").cookie(sessions.CookieName)
	const number = "+14155550142"
	if st, m := sendCode(t, x.app, map[string]string{"dest": number, "type": "phone", "applicationId": "admin/acme-files"}); st != 200 || m["status"] != "ok" {
		t.Fatalf("send: %d %v", st, m)
	}
	put := func(client string) map[string]any {
		t.Helper()
		req := fromPage(jsonReq("PUT", PathAddress, map[string]string{"clientId": client, "address": number, "code": x.sent.newest(t)}))
		req.Header.Set("Cookie", home)
		_, raw := do(t, x.app, req)
		return decode(t, raw)
	}
	for _, other := range []string{"acme-console", "acme-portal"} {
		if m := put(other); m["status"] == "ok" {
			t.Errorf("a code of acme-files added an address at %s", other)
		}
	}
	if m := put("acme-files"); m["status"] != "ok" || userRowIn(t, x.db, "acme", "alice").Phone != number {
		t.Errorf("at acme-files: %v", m)
	}
}

// A second factor asked for on the way finishes that sign-in and no other, on a code that
// is no more general than the first, and leaves no browser that skips it next time.
func TestLogin_ASecondFactorFinishesWhereItBegan(t *testing.T) {
	x := throughAcme(t)
	org, err := orm.Get[schema.Organization](x.db, "admin/acme")
	if err != nil {
		t.Fatal(err)
	}
	org.MfaRememberInHours = 24
	if err := org.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	edit(t, x.db, "acme", "alice", func(u *schema.User) {
		u.EmailVerified, u.MfaEmailEnabled, u.PreferredMfaType = true, true, factor.Email
	})
	begin := func(client string) string {
		t.Helper()
		a := x.post(t, client, map[string]string{"password": "pw"}, "")
		if a.data() != NextMfa || a.session() || a.cookie(challengeCookie) == "" {
			t.Fatalf("held: %v, session %v", a.env, a.session())
		}
		return a.cookie(challengeCookie)
	}
	finish := func(held, client, typ string) reply {
		t.Helper()
		req := fromPage(jsonReq("POST", PathLogin, map[string]any{"type": typ, "clientId": client, "redirectUri": acmeRedirect, "scope": "openid",
			"mfaType": factor.Email, "passcode": x.sent.newest(t), "enableMfaRemember": true,
			"codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"}))
		req.Header.Set("Cookie", held)
		resp, body := do(t, x.app, req)
		return reply{decode(t, body), resp.Cookies()}
	}
	for i, client := range theirs {
		held := begin(client)
		if ok, err := otp.Verify(tctx(), x.db, userRowIn(t, x.db, "acme", "alice"), "alice@acme.example", x.sent.newest(t), time.Now()); ok || err != nil {
			t.Errorf("the second factor's code is a general one: %v %v", ok, err)
		}
		for _, other := range []string{"acme-console", theirs[1-i], ""} {
			if a := finish(held, other, "code"); a.ok() || a.session() {
				t.Errorf("begun through %s, finished through %q: %v", client, other, a.env)
			}
		}
		if a := finish(held, client, "login"); a.ok() || a.session() {
			t.Errorf("finished as a sign-in to IAM: %v", a.env)
		}
		a := finish(held, client, "code")
		if !a.ok() || a.session() {
			t.Errorf("finished where it began: %v, session %v", a.env, a.session())
		}
		if a.cookie(rememberCookie) != "" {
			t.Error("its browser is asked for no second factor anywhere from now on")
		}
	}
	a := finish(begin("acme-console"), "acme-console", "code")
	if !a.ok() || !a.session() || a.cookie(rememberCookie) == "" {
		t.Errorf("the control, the platform's: %v, session %v", a.env, a.session())
	}
}

// A code asked for again on the way, by each of the three requests that can, is still one
// for that sign-in alone.
func TestLogin_ASecondFactorSentAgainIsNoMoreGeneral(t *testing.T) {
	for path, body := range map[string]map[string]any{
		PathLogin:        {"resend": true, "mfaType": factor.Email},
		PathLoginFactors: {"mfaType": factor.Email},
		PathMfaSend:      {"mfaType": factor.Email},
	} {
		x := throughAcme(t)
		secret, _, err := factor.Enroll("acme/alice", "Hanzo")
		if err != nil {
			t.Fatal(err)
		}
		edit(t, x.db, "acme", "alice", func(u *schema.User) {
			u.EmailVerified, u.TotpSecret, u.PreferredMfaType = true, secret, factor.App
		})
		held := x.post(t, "acme-files", map[string]string{"password": "pw"}, "").cookie(challengeCookie)
		req := fromPage(jsonReq("POST", path, body))
		req.Header.Set("Cookie", held)
		if _, raw := do(t, x.app, req); decode(t, raw)["status"] != "ok" {
			t.Fatalf("%s: %s", path, raw)
		}
		code := x.sent.newest(t)
		if ok, err := otp.Verify(tctx(), x.db, userRowIn(t, x.db, "acme", "alice"), "alice@acme.example", code, time.Now()); ok || err != nil {
			t.Errorf("%s sent a general code: %v %v", path, ok, err)
		}
		fin := fromPage(jsonReq("POST", PathLogin, map[string]any{"type": "code", "clientId": "acme-files", "redirectUri": acmeRedirect, "scope": "openid",
			"mfaType": factor.Email, "passcode": code, "codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"}))
		fin.Header.Set("Cookie", held)
		if _, raw := do(t, x.app, fin); decode(t, raw)["status"] != "ok" {
			t.Errorf("%s: its code does not finish the sign-in: %s", path, raw)
		}
	}
}

// A passkey, first or second, is shown to IAM's page alone. The sign-in it finishes is
// still the one that was begun.
func TestPasskey_ThroughSomebodyElsesApplicationOpensNoSession(t *testing.T) {
	app, db, home := passkeyServer(t)
	seedApp(t, db, appOpts{clientID: "files", redirectURIs: []string{testRedirect}})
	a := newAuthenticator(t)
	if env := enroll(t, app, home, a, attested); env["status"] != "ok" {
		t.Fatalf("enroll: %v", env)
	}
	seedOrg(t, db, "hanzo")
	org, err := orm.Get[schema.Organization](db, "admin/hanzo")
	if err != nil {
		t.Fatal(err)
	}
	org.MfaRememberInHours = 24
	if err := org.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	count := uint32(0)
	assert := func(challenge, held, client string) reply {
		t.Helper()
		count++
		q := url.Values{"responseType": {"code"}, "clientId": {client}, "redirectUri": {testRedirect}, "scope": {"openid"}, "enableMfaRemember": {"true"},
			"codeChallenge": {pkce.Challenge(signinVerifier)}, "challengeMethod": {"S256"}}
		req, _ := http.NewRequest("POST", PathWebauthnLoginFinish+"?"+q.Encode(), bytes.NewReader(a.sign(t, challenge, handleFor(t, db, "hanzo", "alice"), testRPID, signPresent, count)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", held)
		resp, raw := do(t, app, fromPage(req))
		return reply{decode(t, raw), resp.Cookies()}
	}
	first := func(client string) reply {
		challenge, held := begin(t, app, PathWebauthnLoginBegin+"?owner=hanzo&name=alice", "")
		return assert(challenge, held, client)
	}
	if r := first("files"); !r.ok() || r.session() {
		t.Errorf("a passkey for files: %v, session %v", r.env, r.session())
	}
	if r := first("conf"); !r.ok() || !r.session() {
		t.Errorf("the control, the platform's: %v, session %v", r.env, r.session())
	}

	secret, _, err := factor.Enroll("hanzo/alice", "Hanzo")
	if err != nil {
		t.Fatal(err)
	}
	edit(t, db, "hanzo", "alice", func(u *schema.User) { u.TotpSecret, u.PreferredMfaType = secret, factor.App })
	second := func(began, ends string) reply {
		t.Helper()
		resp, _ := do(t, app, jsonReq("POST", PathLogin, map[string]string{"organization": "hanzo", "username": "alice", "password": "pw", "type": "code",
			"clientId": began, "redirectUri": testRedirect, "codeChallenge": pkce.Challenge(signinVerifier), "codeChallengeMethod": "S256"}))
		req := formReqNoBody("GET", PathWebauthnLoginBegin)
		req.Header.Set("Cookie", challengeCookie+"="+challengeOf(t, resp))
		resp, raw := do(t, app, req)
		held := reply{cookies: resp.Cookies()}.cookie(webauthnAssertCookie)
		return assert(decodeAny(t, raw)["publicKey"].(map[string]any)["challenge"].(string), held, ends)
	}
	if r := second("files", "conf"); r.ok() || r.session() {
		t.Errorf("begun through files, finished through the platform's: %v, session %v", r.env, r.session())
	}
	if r := second("files", "files"); !r.ok() || r.session() || r.cookie(rememberCookie) != "" {
		t.Errorf("finished where it began: %v, session %v", r.env, r.session())
	}
	if r := second("conf", "conf"); !r.ok() || !r.session() || r.cookie(rememberCookie) == "" {
		t.Errorf("the control, the platform's: %v, session %v", r.env, r.session())
	}
}

// What changes for a person who signs in at IAM's page for somebody else's application,
// and what does not. The first is the price of the rule.
func TestLogin_WhatIsAskedAgainAfterSomebodyElsesApplication(t *testing.T) {
	x := throughAcme(t)
	silent := func(client, cookie string) string {
		t.Helper()
		loc := requireRedirect(t, authorizeWith(t, x.app, url.Values{"client_id": {client}, "redirect_uri": {acmeRedirect}, "response_type": {"code"},
			"scope": {"openid"}, "state": {"s"}, "prompt": {"none"}, "code_challenge": {pkce.Challenge(signinVerifier)}, "code_challenge_method": {"S256"}}, cookie, nil), acmeRedirect)
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatal(err)
		}
		if e := u.Query().Get("error"); e != "" {
			return e
		}
		return "a code"
	}

	// Signed in to acme-files alone. IAM remembers nobody in this browser: the next
	// application asks, the same one asks again, no account is listed.
	a := x.post(t, "acme-files", map[string]string{"password": "pw"}, "")
	jar := ""
	for _, ck := range a.cookies {
		if ck.Value != "" {
			jar += ck.Name + "=" + ck.Value + "; "
		}
	}
	for _, next := range []string{"acme-console", "acme-files"} {
		if got := silent(next, jar); got != errLoginRequired {
			t.Errorf("next, %s: %s", next, got)
		}
	}
	if n := len(accountsOn(t, x.app, jar)); n != 0 {
		t.Errorf("%d accounts are listed", n)
	}

	// Signed in at the platform, both open without asking, and she stays signed in at
	// IAM as before. That is unchanged.
	home := x.post(t, "acme-console", map[string]string{"password": "pw"}, "").cookie(sessions.CookieName)
	for _, next := range []string{"acme-console", "acme-files"} {
		if got := silent(next, home); got != "a code" {
			t.Errorf("signed in at the platform, %s: %s", next, got)
		}
	}
	resumed := x.post(t, "acme-files", map[string]string{"username": "", "organization": ""}, home)
	if !resumed.ok() || resumed.data() == "" {
		t.Errorf("resumed through acme-files: %v", resumed.env)
	}
	if n := len(accountsOn(t, x.app, home)); n != 1 {
		t.Errorf("%d accounts are listed after it", n)
	}
	// A credential shown through it adds nothing to the browser that holds one.
	if a := x.post(t, "acme-files", map[string]string{"password": "pw"}, home); !a.ok() || a.session() {
		t.Errorf("again with a password: %v, session %v", a.env, a.session())
	}

	// Its sign-out ends its own grant by handing the tokens back; IAM's holds nothing
	// of that sign-in to end.
	offline := x.post(t, "acme-files", map[string]string{"password": "pw", "scope": "openid offline_access"}, "")
	tok := x.redeem(t, "acme-files", offline.data())
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token: %v", tok)
	}
	if resp, body := do(t, x.app, formReq("POST", PathRevoke, url.Values{"token": {rt}, "token_type_hint": {"refresh_token"}, "client_id": {"acme-files"}})); resp.StatusCode != 200 {
		t.Fatalf("revoke: %d %s", resp.StatusCode, body)
	}
	if st, _ := refresh(t, x.app, "acme-files", rt, nil); st == 200 {
		t.Error("the grant outlived its sign-out")
	}
}

// A password that has to be changed on the way is changed, and the sign-in then goes on
// to the application it was for and no further.
func TestLogin_AChangedPasswordFinishesWithoutASession(t *testing.T) {
	x := throughAcme(t)
	for _, client := range theirs {
		edit(t, x.db, "acme", "alice", func(u *schema.User) { u.NeedUpdatePassword = true })
		pw := "pw"
		if client == theirs[1] {
			pw = invitePassword
		}
		a := x.post(t, client, map[string]string{"password": pw}, "")
		held := a.cookie(challengeCookie)
		if held == "" {
			t.Fatalf("not held: %v", a.env)
		}
		req := fromPage(jsonReq("PUT", PathPassword, map[string]string{"password": invitePassword}))
		req.Header.Set("Cookie", held)
		if _, body := do(t, x.app, req); decode(t, body)["status"] != "ok" {
			t.Fatalf("change: %s", body)
		}
		a = x.post(t, client, map[string]string{"username": "", "organization": ""}, held)
		if !a.ok() || a.session() {
			t.Errorf("finished through %s: %v, session %v", client, a.env, a.session())
		}
	}
}

// The step that sets an account up, a password in place of one somebody else set, is the
// account itself. A code passed on by such an application does not lead to it; the
// password does, for its holder could take that step at IAM.
func TestLogin_ACodeOfSomebodyElsesApplicationSetsNoAccountUp(t *testing.T) {
	x := throughAcme(t)
	edit(t, x.db, "acme", "alice", func(u *schema.User) { u.NeedUpdatePassword = true })
	for _, client := range theirs {
		a := x.post(t, client, map[string]string{"code": x.code(t, id(client), "alice@acme.example")}, "")
		if a.ok() || a.cookie(challengeCookie) != "" || a.env["code"] != CodeLoginRequired {
			t.Errorf("through %s: %v", client, a.env)
		}
		if a := x.post(t, client, map[string]string{"password": "pw"}, ""); a.data() != NeedUpdatePassword {
			t.Errorf("by password through %s: %v", client, a.env)
		}
	}
	if a := x.post(t, "acme-console", map[string]string{"code": x.code(t, "admin/acme-console", "alice@acme.example")}, ""); a.data() != NeedUpdatePassword {
		t.Errorf("the control, the platform's: %v", a.env)
	}
}

func userRowIn(t *testing.T, db orm.DB, org, name string) *schema.User {
	t.Helper()
	u, err := orm.Get[schema.User](db, org+"/"+name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
