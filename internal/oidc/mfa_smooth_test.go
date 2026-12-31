// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
)

func TestAllowListPreferredFirstOrdering(t *testing.T) {
	db := openTestDB(t)
	bindSender(t, &fakeSender{})
	seedApp(t, db, appOpts{clientID: "acme-app", secret: "s3cret"})

	u := orm.New[schema.User](db)
	u.Owner = "acme"
	u.Name = "z"
	u.Email = "z@hanzo.ai"
	u.Phone = "+14155551234"
	u.EmailVerified = true
	secret, _, err := factor.Enroll("acme/z", "Hanzo")
	if err != nil {
		t.Fatal(err)
	}
	factor.Add(u, factor.App, secret)
	factor.Add(u, factor.SMS, "")
	factor.Add(u, factor.Email, "")

	org := &schema.Organization{Name: "acme", MfaRememberInHours: 12}

	// Preferring email puts email first, followed by canonical webauthn, app, sms.
	if err := factor.Prefer(u, factor.Email); err != nil {
		t.Fatal(err)
	}
	allow := allowListFor(u, org, "", false, true)
	got := offeredTypes(allow)
	want := []string{factor.Email, factor.WebAuthn, factor.App, factor.SMS}
	if len(got) != len(want) {
		t.Fatalf("offered = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("offered[%d] = %q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}
	if !allow[0].IsPreferred || allow[1].IsPreferred {
		t.Fatalf("expected only first factor preferred: %+v", allow)
	}

	// Preferring app puts app first, followed by webauthn, sms, email.
	if err := factor.Prefer(u, factor.App); err != nil {
		t.Fatal(err)
	}
	gotApp := offeredTypes(allowListFor(u, org, "", false, true))
	wantApp := []string{factor.App, factor.WebAuthn, factor.SMS, factor.Email}
	for i := range wantApp {
		if gotApp[i] != wantApp[i] {
			t.Fatalf("app-preferred offered[%d] = %q, want %q (full=%v)", i, gotApp[i], wantApp[i], gotApp)
		}
	}
}

func TestMfaChallengeAndSendFlow(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})

	o := orm.New[schema.Organization](db)
	o.Owner, o.Name, o.MfaRememberInHours = "admin", "hanzo", 24
	o.SetId("admin/hanzo")
	if err := o.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	secret := enrolled(t, db, "z", "pw")
	u := userRow(t, db, "z")
	u.Phone = "+14155551234"
	factor.Add(u, factor.SMS, "")
	factor.Add(u, factor.Email, "")
	if err := factor.Prefer(u, factor.SMS); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Missing cookie fails closed with CodeLoginRequired.
	_, noCookieBody := do(t, app, jsonReq("GET", PathMfaChallenge, nil))
	if m := decode(t, noCookieBody); m["status"] != "error" || m["code"] != CodeLoginRequired {
		t.Fatalf("GET %s without cookie = %#v, want login_required", PathMfaChallenge, m)
	}

	// Password sign-in sends SMS (preferred) and keeps app & email offered.
	resp, loginBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "z", "password": "pw",
		"type": "code", "clientId": "hanzo-app",
	}))
	lm := decode(t, loginBody)
	if lm["data"] != NextMfa {
		t.Fatalf("login data = %#v, want %q", lm["data"], NextMfa)
	}
	if len(f.sent) != 1 || f.sent[0].Channel != otp.Phone || f.sent[0].To != "+14155551234" {
		t.Fatalf("expected 1 SMS to +14155551234, got %+v", f.sent)
	}
	cid := challengeOf(t, resp)

	// Non-destructive inspection via GET /v1/iam/mfa/challenge (twice to prove non-destructive).
	for i := 0; i < 2; i++ {
		req := jsonReq("GET", PathMfaChallenge, nil)
		req.Header.Set("Cookie", challengeCookie+"="+cid)
		_, chBody := do(t, app, req)
		cm := decode(t, chBody)
		if cm["status"] != "ok" {
			t.Fatalf("GET %s #%d failed: %#v", PathMfaChallenge, i+1, cm)
		}
		data := cm["data"].(map[string]any)
		if data["kind"] != KindMfa {
			t.Fatalf("kind = %#v, want %q", data["kind"], KindMfa)
		}
		factors := data["factors"].([]any)
		if len(factors) != 3 {
			t.Fatalf("factors count = %d, want 3 (sms, app, email): %#v", len(factors), factors)
		}
		first := factors[0].(map[string]any)
		if first["mfaType"] != factor.SMS || first["isPreferred"] != true || first["sent"] != true {
			t.Fatalf("first factor = %#v, want preferred sent sms", first)
		}
		if first["mfaRememberInHours"] != float64(24) {
			t.Fatalf("mfaRememberInHours = %#v, want 24", first["mfaRememberInHours"])
		}
		if first["destination"] != "•••• 34" {
			t.Fatalf("sms destination = %#v, want •••• 34", first["destination"])
		}
	}

	// Refuses unoffered / non-delivered factor on POST /v1/iam/mfa/send.
	for _, badType := range []string{factor.App, "carrier-pigeon", ""} {
		req := jsonReq("POST", PathMfaSend, map[string]string{"mfaType": badType})
		req.Header.Set("Cookie", challengeCookie+"="+cid)
		_, b := do(t, app, req)
		if m := decode(t, b); m["status"] != "error" {
			t.Fatalf("POST %s with %q unexpectedly succeeded: %#v", PathMfaSend, badType, m)
		}
	}
	if len(f.sent) != 1 {
		t.Fatalf("refused sends dispatched %d extra messages", len(f.sent)-1)
	}

	// Switch to Email on-demand via POST /v1/iam/mfa/send (ignoring any client-supplied destination).
	sendReq := jsonReq("POST", PathMfaSend, map[string]string{
		"mfaType":     factor.Email,
		"destination": "attacker@evil.example",
	})
	sendReq.Header.Set("Cookie", challengeCookie+"="+cid)
	_, sendBody := do(t, app, sendReq)
	sm := decode(t, sendBody)
	if sm["status"] != "ok" {
		t.Fatalf("POST %s email failed: %#v", PathMfaSend, sm)
	}
	sdata := sm["data"].(map[string]any)
	if sdata["mfaType"] != factor.Email || sdata["sent"] != true || sdata["destination"] != "z•••@hanzo.ai" {
		t.Fatalf("send data = %#v", sdata)
	}
	if len(f.sent) != 2 || f.sent[1].Channel != otp.Email || f.sent[1].To != "z@hanzo.ai" {
		t.Fatalf("expected email to z@hanzo.ai, got %+v", f.sent)
	}

	// Rate limit: immediate resend of email inside ResendInterval returns otp.ErrTooSoon.
	againReq := jsonReq("POST", PathMfaSend, map[string]string{"mfaType": factor.Email})
	againReq.Header.Set("Cookie", challengeCookie+"="+cid)
	_, againBody := do(t, app, againReq)
	am := decode(t, againBody)
	if am["status"] != "error" || am["msg"] != otp.ErrTooSoon.Error() {
		t.Fatalf("rate-limited resend = %#v, want %q", am, otp.ErrTooSoon.Error())
	}

	// Complete challenge with emailed OTP (or TOTP; here emailed OTP proves end-to-end).
	_ = secret
	_, finBody := do(t, app, jsonReq("POST", PathLogin, map[string]any{
		"type": "code", "clientId": "hanzo-app", "challenge": cid,
		"mfaType": factor.Email, "passcode": codeIn(t, f.sent[1].Body),
	}))
	if fm := decode(t, finBody); fm["status"] != "ok" || fm["data"] == NextMfa {
		t.Fatalf("finishing challenge with emailed OTP failed: %#v", fm)
	}
}

func TestMfaChallengeEndpoint_Federation(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "webapp", secret: "s3cret", redirectURIs: []string{testRedirect}})
	fedEnroll(t, db, "alice", "alice@example.com")

	p := fedResumeParams{ClientId: "webapp", RedirectUri: testRedirect, AppState: fedAppState, Scope: "openid"}
	payload, _ := json.Marshal(p)
	id, err := MintChallenge(context.Background(), db, KindFederation, "hanzo/alice", string(payload), []string{factor.App}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	req := jsonReq("GET", PathMfaChallenge, nil)
	req.Header.Set("Cookie", challengeCookie+"="+id)
	_, body := do(t, app, req)
	m := decode(t, body)
	if m["status"] != "ok" {
		t.Fatalf("GET %s for federation failed: %#v", PathMfaChallenge, m)
	}
	data := m["data"].(map[string]any)
	if data["kind"] != KindFederation {
		t.Fatalf("kind = %#v, want %q", data["kind"], KindFederation)
	}
	factors := data["factors"].([]any)
	if len(factors) != 1 || factors[0].(map[string]any)["mfaType"] != factor.App {
		t.Fatalf("federation factors = %#v, want [app]", factors)
	}
}

func TestNonMandatoryPasskeyOfferedAsMfaAndCancelPreservesChallenge(t *testing.T) {
	pin(t)
	app, db := newServer(t)
	seedApp(t, db, appOpts{platform: true, clientID: "acme-web", secret: "s3cret", redirectURIs: []string{testRedirect}})
	appRow, err := orm.Get[schema.Application](db, "admin/acme-web")
	if err != nil {
		t.Fatal(err)
	}
	appRow.Organization = "acme"
	if err := appRow.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	seedUserInOrg(t, db, "acme", "alice", "alice@acme.test", "pw")

	// Enroll both TOTP (preferred) and a WebAuthn passkey for non-mandatory org user.
	secret, _, err := factor.Enroll("acme/alice", "Hanzo")
	if err != nil {
		t.Fatal(err)
	}
	u, err := orm.Get[schema.User](db, "acme/alice")
	if err != nil {
		t.Fatal(err)
	}
	factor.Add(u, factor.App, secret)
	if err := factor.Prefer(u, factor.App); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Sign in once to enroll passkey via session cookie.
	sessResp, _ := do(t, app, formReq("POST", PathLogin, map[string][]string{
		"organization": {"acme"}, "application": {"acme-web"},
		"username": {"alice"}, "password": {"pw"}, "type": {"login"},
	}))
	mfaID0 := challengeOf(t, sessResp)
	fin0Resp, fin0Body := do(t, app, jsonReq("POST", PathLogin, map[string]any{
		"type": "login", "application": "acme-web", "challenge": mfaID0,
		"mfaType": factor.App, "passcode": passcode(t, secret),
	}))
	if m := decode(t, fin0Body); m["status"] != "ok" {
		t.Fatalf("initial TOTP login failed: %#v", m)
	}
	sessCookie := ""
	for _, ck := range fin0Resp.Cookies() {
		if ck.Name == sessions.CookieName && ck.Value != "" {
			sessCookie = ck.Name + "=" + ck.Value
		}
	}
	if sessCookie == "" {
		t.Fatal("initial TOTP login set no session cookie")
	}
	a := newAuthenticator(t)
	if env := enroll(t, app, sessCookie, a, attested); env["status"] != "ok" {
		t.Fatalf("passkey enroll failed: %#v", env)
	}

	// Now sign in again with password -> NextMfa MUST offer BOTH app (preferred) and webauthn!
	pwResp, pwBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "acme", "username": "alice", "password": "pw",
		"type": "code", "clientId": "acme-web", "redirectUri": testRedirect,
	}))
	pm := decode(t, pwBody)
	if pm["data"] != NextMfa {
		t.Fatalf("login data = %#v, want NextMfa", pm["data"])
	}
	list := pm["data2"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["mfaType"] != factor.App || list[1].(map[string]any)["mfaType"] != factor.WebAuthn {
		t.Fatalf("offered = %#v, want [app, webauthn]", list)
	}
	mfaID := challengeOf(t, pwResp)

	// Begin WebAuthn MFA assertion; verify it sets __Host-hanzo_webauthn and leaves __Host-hanzo_challenge intact.
	beginReq := formReqNoBody("GET", PathWebauthnLoginBegin)
	beginReq.Header.Set("Cookie", challengeCookie+"="+mfaID)
	mbResp, mbBody := do(t, app, beginReq)
	var assertCk string
	for _, ck := range mbResp.Cookies() {
		if ck.Name == webauthnAssertCookie && ck.Value != "" {
			assertCk = ck.Name + "=" + ck.Value
		}
		if ck.Name == challengeCookie {
			t.Fatalf("WebAuthn MFA begin must not overwrite %s", challengeCookie)
		}
	}
	if assertCk == "" {
		t.Fatalf("WebAuthn MFA begin did not set %s", webauthnAssertCookie)
	}
	mfaChallenge := decodeAny(t, mbBody)["publicKey"].(map[string]any)["challenge"].(string)

	// Even after starting WebAuthn, GET /v1/iam/mfa/challenge still sees the live KindMfa challenge (cancel safety).
	chkReq := jsonReq("GET", PathMfaChallenge, nil)
	chkReq.Header.Set("Cookie", challengeCookie+"="+mfaID)
	if _, b := do(t, app, chkReq); decode(t, b)["status"] != "ok" {
		t.Fatalf("KindMfa challenge was lost after starting WebAuthn begin: %s", b)
	}

	// Completing the WebAuthn assertion finishes the MFA login and mints a code.
	finReq, _ := http.NewRequest("POST", PathWebauthnLoginFinish+"?responseType=code&clientId=acme-web&redirectUri="+url.QueryEscape(testRedirect), nil)
	_ = finReq
	resEnv := finish(t, app, PathWebauthnLoginFinish+"?responseType=code&clientId=acme-web&redirectUri="+url.QueryEscape(testRedirect),
		assertCk, a.sign(t, mfaChallenge, handleFor(t, db, "acme", "alice"), testRPID, signPresent, 1))
	if resEnv["status"] != "ok" || resEnv["data"] == NextMfa || resEnv["data"] == RequiredMfa {
		t.Fatalf("completing non-mandatory WebAuthn MFA failed: %#v", resEnv)
	}
}
