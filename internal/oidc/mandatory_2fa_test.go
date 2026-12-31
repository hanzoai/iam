// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	old, had := os.LookupEnv(key)
	_ = os.Unsetenv(key)
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

// TestMandatory2FA_EmailOTPCannotBypass verifies that an admin/hanzo user
// signing in via email OTP cannot bypass mandatory 2FA — enrolled users must
// complete TOTP/WebAuthn/SMS, and unenrolled users (even with mfaEmailEnabled)
// are diverted to RequiredMfa enrollment with zero tokens minted.
func TestMandatory2FA_EmailOTPCannotBypass(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{platform: true, clientID: "hanzo-app", secret: "s3cret", codeSignin: true})

	// 1. Enrolled TOTP user signing in via email OTP MUST still face NextMfa (app).
	secret := enrolled(t, db, "alice", "pw")
	u := userRow(t, db, "alice")
	if err := otp.Issue(context.Background(), db, "hanzo", "alice@hanzo.ai", "", u, time.Now()); err != nil {
		t.Fatal(err)
	}

	resp, body := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "alice@hanzo.ai", "code": f.newest(t),
		"type": "code", "clientId": "hanzo-app",
	}))
	m := decode(t, body)
	if m["status"] != "ok" || m["data"] != NextMfa {
		t.Fatalf("email OTP login for TOTP-enrolled hanzo user = %#v, want NextMfa", m)
	}
	if n := tokens(t, db); n != 0 {
		t.Fatalf("%d token(s) minted before TOTP", n)
	}
	// Answering with TOTP completes login.
	_, body2 := do(t, app, jsonReq("POST", PathLogin, map[string]any{
		"type": "code", "clientId": "hanzo-app", "challenge": challengeOf(t, resp),
		"mfaType": factor.App, "passcode": passcode(t, secret),
	}))
	if m2 := decode(t, body2); m2["status"] != "ok" || m2["data"] == NextMfa || m2["data"] == RequiredMfa {
		t.Fatalf("TOTP finish after email OTP failed: %#v", m2)
	}

	// 2. Unenrolled hanzo user with ONLY mfaEmailEnabled=true MUST still be forced
	// into RequiredMfa enrollment (email OTP alone never satisfies mandatory 2FA).
	seedUser(t, db, "bob", "bob@hanzo.ai", "pw")
	bob := userRow(t, db, "bob")
	factor.Add(bob, factor.Email, "")
	_ = factor.Prefer(bob, factor.Email)
	if err := bob.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := otp.Issue(context.Background(), db, "hanzo", "bob@hanzo.ai", "", bob, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, bBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "bob@hanzo.ai", "code": f.newest(t),
		"type": "code", "clientId": "hanzo-app",
	}))
	if bm := decode(t, bBody); bm["status"] != "ok" || bm["data"] != RequiredMfa {
		t.Fatalf("email-only hanzo user login = %#v, want RequiredMfa", bm)
	}
}

// TestMandatory2FA_GooglePlusPhoneWorksAndEnforces2FA verifies the live user
// flow: a hanzo user with Google + Phone SMS MFA enrolled signs in with Google,
// is challenged for SMS OTP at /login/mfa, and completes login — while a lone
// SMS code login without a second factor cannot bypass 2FA.
func TestMandatory2FA_GooglePlusPhoneWorksAndEnforces2FA(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	app, db := newServer(t)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{platform: true, clientID: "webapp", secret: "s3cret", redirectURIs: []string{testRedirect}, codeSignin: true})
	seedUser(t, db, "z", "alice@example.com", "pw")

	u := userRow(t, db, "z")
	u.Phone = "+14155550100"
	factor.Add(u, factor.SMS, "")
	if err := factor.Prefer(u, factor.SMS); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	m := newMockOIDC(t, fedGoogleCID)
	seedOIDCProvider(t, db, "webapp", m)

	// 1. Google login -> redirects to /login/mfa (no code minted) and sends SMS code.
	q, cookie := beginAuthorize(t, app, "webapp", fedProvGoogle)
	m.mu.Lock()
	m.nonce = q.Get("nonce")
	m.mu.Unlock()

	resp := callback(t, app, q.Get("state"), "idp-code-1", cookie)
	if loc := resp.Header.Get("Location"); !strings.HasSuffix(loc, PathMfaVerify) {
		t.Fatalf("Google+phone user redirect = %q, want suffix %q", loc, PathMfaVerify)
	}
	if n := tokens(t, db); n != 0 {
		t.Fatalf("%d token(s) minted before phone 2FA", n)
	}
	if len(f.sent) != 1 || f.sent[0].Channel != otp.Phone || f.sent[0].To != "+14155550100" {
		t.Fatalf("expected 1 SMS sent to +14155550100, got %+v", f.sent)
	}
	smsCode := codeIn(t, f.sent[0].Body)

	// 2. Answer /v1/iam/oauth/federation/mfa with SMS code -> RP redirect with code!
	req := jsonReq("POST", PathFederationMfa, map[string]string{"mfaType": factor.SMS, "passcode": smsCode})
	req.Header.Set("Cookie", challengeCookie+"="+challengeOf(t, resp))
	_, body := do(t, app, req)
	mm := decode(t, body)
	if mm["status"] != "ok" {
		t.Fatalf("Google+phone resume failed: %#v", mm)
	}
	rurl, _ := mm["data"].(string)
	cb, _ := url.Parse(rurl)
	if !strings.HasPrefix(rurl, testRedirect) || cb.Query().Get("code") == "" {
		t.Fatalf("expected RP redirect with code, got %q", rurl)
	}

	// 3. A texted code alone on an SMS-only hanzo user MUST NOT waive 2FA, and must
	// not open enrollment either: with no confirmed address there is nothing to ask.
	textIn := func() map[string]any {
		t.Helper()
		age(t, db, time.Minute)
		if err := otp.Issue(context.Background(), db, "hanzo", "+14155550100", "", userRow(t, db, "z"), time.Now()); err != nil {
			t.Fatal(err)
		}
		_, b := do(t, app, jsonReq("POST", PathLogin, map[string]string{
			"organization": "hanzo", "username": "+14155550100", "code": f.newest(t),
			"type": "code", "clientId": "webapp", "redirectUri": testRedirect,
		}))
		return decode(t, b)
	}
	unconfirmed := userRow(t, db, "z")
	unconfirmed.EmailVerified = false
	if err := unconfirmed.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m := textIn(); m["status"] == "ok" {
		t.Fatalf("a texted code alone signed in or opened enrollment: %#v", m)
	}
	// With a confirmed address, the second step is a code sent there.
	confirmed := userRow(t, db, "z")
	confirmed.EmailVerified = true
	if err := confirmed.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	m2 := textIn()
	if m2["data"] != NextMfa {
		t.Fatalf("texted code on a mandatory-2FA org = %#v, want NextMfa over email", m2)
	}
	if last := f.sent[len(f.sent)-1]; last.Channel != otp.Email {
		t.Fatalf("second step went over %q, want email", last.Channel)
	}
}

// TestMandatory2FA_FederationEnrollAndResume verifies that an unenrolled hanzo
// user signing in via Google is diverted to /login/mfa?enroll=1 with a scoped
// KindEnroll cookie (zero tokens, zero Google link written), and completes the
// federated sign-in only after enrolling and verifying a strong 2FA factor.
func TestMandatory2FA_FederationEnrollAndResume(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "webapp", secret: "s3cret", redirectURIs: []string{testRedirect}})
	seedUser(t, db, "denis", "alice@example.com", "pw") // zero 2FA enrolled
	m := newMockOIDC(t, fedGoogleCID)
	seedOIDCProvider(t, db, "webapp", m)

	q, cookie := beginAuthorize(t, app, "webapp", fedProvGoogle)
	m.mu.Lock()
	m.nonce = q.Get("nonce")
	m.mu.Unlock()

	resp := callback(t, app, q.Get("state"), "idp-code-1", cookie)
	loc := resp.Header.Get("Location")
	if !strings.HasSuffix(loc, PathMfaVerify+"?enroll=1") {
		t.Fatalf("unenrolled federated user redirect = %q, want suffix %q", loc, PathMfaVerify+"?enroll=1")
	}
	if n := tokens(t, db); n != 0 {
		t.Fatalf("%d token(s) minted before enrollment", n)
	}
	if u := userRow(t, db, "denis"); u.Google != "" {
		t.Fatalf("Google link written before 2FA enrollment: %+v", u)
	}
	enrollID := challengeOf(t, resp)

	// Attempting to finish federation before enrolling MUST fail closed.
	preReq := jsonReq("POST", PathFederationMfa, map[string]string{"challenge": enrollID})
	if _, b := do(t, app, preReq); decode(t, b)["status"] != "error" {
		t.Fatalf("federation completed before enrollment: %s", b)
	}

	// Simulate verified TOTP enrollment completing on the KindEnroll challenge.
	secret, _, err := factor.Enroll("hanzo/denis", "Hanzo")
	if err != nil {
		t.Fatal(err)
	}
	u := userRow(t, db, "denis")
	factor.Add(u, factor.App, secret)
	_ = factor.Prefer(u, factor.App)
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := MarkEnrollComplete(context.Background(), db, enrollID, factor.App); err != nil {
		t.Fatal(err)
	}

	// Now federation resume succeeds, mints code, and writes Google link.
	finReq := jsonReq("POST", PathFederationMfa, map[string]string{"challenge": enrollID})
	_, finBody := do(t, app, finReq)
	fm := decode(t, finBody)
	if fm["status"] != "ok" {
		t.Fatalf("federation resume after enrollment failed: %#v", fm)
	}
	rurl, _ := fm["data"].(string)
	cb, _ := url.Parse(rurl)
	if !strings.HasPrefix(rurl, testRedirect) || cb.Query().Get("code") == "" {
		t.Fatalf("expected RP redirect with code, got %q", rurl)
	}
	if u := userRow(t, db, "denis"); u.Google != m.sub {
		t.Fatalf("Google link not written after completed enrollment: %+v", u)
	}
}

// TestMandatory2FA_WebAuthnEnrollAndChallenge exercises WebAuthn passkey
// enrollment using a scoped KindEnroll challenge (no full session/bearer),
// followed by passkey login (allowed) and password login on the passkey-only
// account (must challenge with NextMfa offering webauthn and complete via
// passkey assertion).
func TestMandatory2FA_WebAuthnEnrollAndChallenge(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
	seedUser(t, db, "woo", "woo@hanzo.ai", "pw")

	// 1. Password login for unenrolled hanzo/woo -> RequiredMfa + KindEnroll challenge.
	loginResp, loginBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "woo", "password": "pw",
		"type": "code", "clientId": "conf", "redirectUri": testRedirect,
	}))
	lm := decode(t, loginBody)
	if lm["status"] != "ok" || lm["data"] != RequiredMfa {
		t.Fatalf("login = %#v, want RequiredMfa", lm)
	}
	enrollID := challengeOf(t, loginResp)

	// 2. Enroll a UV=true WebAuthn passkey using ONLY the KindEnroll challenge
	// (no session cookie, no bearer token).
	a := newAuthenticator(t)
	beginReq := formReqNoBody("GET", PathWebauthnRegisterBegin)
	beginReq.Header.Set("X-MFA-Challenge", enrollID)
	bResp, bBody := do(t, app, beginReq)
	regCookie := cookieKV(bResp.Header.Get("Set-Cookie"))
	challenge := decodeAny(t, bBody)["publicKey"].(map[string]any)["challenge"].(string)

	finBody := finish(t, app, PathWebauthnRegisterFinish, regCookie, a.attest(t, challenge, attested))
	if finBody["status"] != "ok" {
		t.Fatalf("webauthn registerFinish during KindEnroll failed: %#v", finBody)
	}

	// 3. Complete the original login using the completed KindEnroll challenge.
	_, doneBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{"challenge": enrollID}))
	dm := decode(t, doneBody)
	if dm["status"] != "ok" || dm["data"] == RequiredMfa || dm["data"] == NextMfa {
		t.Fatalf("finish login after passkey enrollment failed: %#v", dm)
	}

	// 4. Subsequent passkey login satisfies mandatory 2FA directly (UV=true).
	ac, ah := begin(t, app, PathWebauthnLoginBegin+"?owner=hanzo&name=woo", "")
	pEnv := finish(t, app, PathWebauthnLoginFinish+"?responseType=code&clientId=conf&redirectUri="+url.QueryEscape(testRedirect), ah,
		a.sign(t, ac, handleFor(t, db, "hanzo", "woo"), testRPID, signPresent, 1))
	if pEnv["status"] != "ok" || pEnv["data"] == NextMfa || pEnv["data"] == RequiredMfa {
		t.Fatalf("passkey login for passkey-only hanzo user failed: %#v", pEnv)
	}

	// 5. Subsequent password login on passkey-only hanzo/woo MUST NOT bypass 2FA:
	// Gate returns NextMfa offering webauthn, and mints ZERO new tokens.
	before := tokens(t, db)
	pwResp, pwBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "woo", "password": "pw",
		"type": "code", "clientId": "conf", "redirectUri": testRedirect,
	}))
	pwm := decode(t, pwBody)
	if pwm["status"] != "ok" || pwm["data"] != NextMfa {
		t.Fatalf("password login on passkey-only hanzo user = %#v, want NextMfa", pwm)
	}
	if tokens(t, db) != before {
		t.Fatal("password alone minted a token for a passkey-only hanzo account")
	}
	mfaID := challengeOf(t, pwResp)

	// 6. Complete the NextMfa webauthn challenge via assertBegin (with X-MFA-Challenge)
	// + assertFinish -> mints code!
	mfaBegin := formReqNoBody("GET", PathWebauthnLoginBegin)
	mfaBegin.Header.Set("X-MFA-Challenge", mfaID)
	mbResp, mbBody := do(t, app, mfaBegin)
	mfaAssertCookie := cookieKV(mbResp.Header.Get("Set-Cookie"))
	mfaChallenge := decodeAny(t, mbBody)["publicKey"].(map[string]any)["challenge"].(string)

	resEnv := finish(t, app, PathWebauthnLoginFinish+"?responseType=code&clientId=conf&redirectUri="+url.QueryEscape(testRedirect),
		mfaAssertCookie, a.sign(t, mfaChallenge, handleFor(t, db, "hanzo", "woo"), testRPID, signPresent, 2))
	if resEnv["status"] != "ok" || resEnv["data"] == NextMfa || resEnv["data"] == RequiredMfa {
		t.Fatalf("completing NextMfa webauthn challenge failed: %#v", resEnv)
	}
	if tokens(t, db) != before+1 {
		t.Fatalf("expected 1 new token after WebAuthn 2FA completion, got delta %d", tokens(t, db)-before)
	}
}

// TestMandatory2FA_ROPCRefusedM2MAndRegularOrgsUnaffected verifies:
//   - ROPC (grant_type=password) is refused for mandatory-2FA orgs.
//   - M2M client_credentials (hanzo-cloud / hanzo-ci) is completely unaffected.
//   - Regular non-required orgs (acme) remain unaffected unless they opt in.
//   - Stale pre-2FA browser sessions cannot silently mint codes for unenrolled
//     admin/hanzo accounts.
func TestMandatory2FA_ROPCRefusedM2MAndRegularOrgsUnaffected(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	app, db := newServer(t)

	// Confidential hanzo app for ROPC + M2M client_credentials.
	seedApp(t, db, appOpts{
		clientID:     "hanzo-cloud",
		secret:       "cloud-secret",
		redirectURIs: []string{testRedirect},
		grants:       []string{"authorization_code", "client_credentials", "password"},
	})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")

	// 1. ROPC for hanzo human user MUST fail closed.
	ropcResp, ropcBody := do(t, app, formReq("POST", PathToken, url.Values{
		"grant_type":    {"password"},
		"client_id":     {"hanzo-cloud"},
		"client_secret": {"cloud-secret"},
		"organization":  {"hanzo"},
		"username":      {"alice"},
		"password":      {"pw"},
	}))
	if ropcResp.StatusCode != 400 || !strings.Contains(string(ropcBody), "two-factor authentication") {
		t.Fatalf("ROPC for hanzo user -> %d %s, want 400 two-factor refusal", ropcResp.StatusCode, ropcBody)
	}

	// 2. M2M client_credentials MUST succeed completely unaffected.
	ccResp, ccBody := do(t, app, formReq("POST", PathToken, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"hanzo-cloud"},
		"client_secret": {"cloud-secret"},
	}))
	if ccResp.StatusCode != 200 || decode(t, ccBody)["access_token"] == "" {
		t.Fatalf("client_credentials M2M grant failed under mandatory 2FA: %d %s", ccResp.StatusCode, ccBody)
	}

	// 3. Regular org (acme) with no MfaItems Required logs in normally.
	acmeOrg := orm.New[schema.Organization](db)
	acmeOrg.Owner, acmeOrg.Name = "admin", "acme"
	acmeOrg.SetId("admin/acme")
	if err := acmeOrg.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	acmeApp := orm.New[schema.Application](db)
	acmeApp.Owner, acmeApp.Name, acmeApp.Organization = "admin", "acme-web", "acme"
	acmeApp.ClientId, acmeApp.ClientSecret = "acme-web", "acme-sec"
	acmeApp.Cert = "cert-hanzo-cloud"
	acmeApp.EnablePassword = true
	acmeApp.RedirectUris = []string{testRedirect}
	acmeApp.SetId("admin/acme-web")
	if err := acmeApp.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	seedUserInOrg(t, db, "acme", "bob", "bob@acme.test", "pw")

	_, acmeBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "acme", "username": "bob", "password": "pw",
		"type": "code", "clientId": "acme-web", "redirectUri": testRedirect,
	}))
	am := decode(t, acmeBody)
	if am["status"] != "ok" || am["data"] == RequiredMfa || am["data"] == NextMfa {
		t.Fatalf("regular org login unexpectedly gated: %#v", am)
	}

	// 4. Stale pre-2FA browser session for unenrolled hanzo/alice MUST NOT mint
	// a silent authorization code on /v1/iam/oauth/authorize prompt=none.
	// Open a session row directly (simulating a pre-rollout cookie).
	sessCookie := mintTestSessionCookie(t, db, "hanzo", "alice", "hanzo-cloud")
	authReq, _ := http.NewRequest("GET", PathAuthorize+"?response_type=code&client_id=hanzo-cloud&redirect_uri="+
		url.QueryEscape(testRedirect)+"&prompt=none&state=s1", nil)
	authReq.Host = "hanzo.id"
	authReq.Header.Set("Cookie", sessCookie)
	authResp, _ := do(t, app, authReq)
	loc := authResp.Header.Get("Location")
	if !strings.Contains(loc, "error=login_required") {
		t.Fatalf("stale pre-2FA session was not forced to re-authenticate: Location=%q", loc)
	}
}

// TestMandatory2FA_GoogleSocialOffersOnDemandEmailConfirmation verifies that:
//   1. A hanzo user enrolled in mandatory 2FA (TOTP/SMS) signing in with Google
//      (social) is offered their verified email as an on-demand 2FA option via
//      GET /v1/iam/mfa/challenge without sending an unsolicited email up front,
//      can request an email confirmation code via POST /v1/iam/mfa/send, and
//      completes federated login with that code.
//   2. Signing in via email link/code still strictly excludes email from NextMfa
//      so email cannot serve as its own second factor.
func TestMandatory2FA_GoogleSocialOffersOnDemandEmailConfirmation(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	app, db := newServer(t)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{platform: true, clientID: "webapp", secret: "s3cret", redirectURIs: []string{testRedirect}, codeSignin: true})

	// Enrolled TOTP user in mandatory-2FA org with verified email.
	_ = enrolled(t, db, "antje", "pw")
	u := userRow(t, db, "antje")
	u.Email = "a@hanzo.ai"
	u.EmailVerified = true
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	m := newMockOIDC(t, fedGoogleCID)
	m.email = "a@hanzo.ai"
	seedOIDCProvider(t, db, "webapp", m)

	// 1. Google login redirects to /login/mfa without sending unsolicited mail.
	q, cookie := beginAuthorize(t, app, "webapp", fedProvGoogle)
	m.mu.Lock()
	m.nonce = q.Get("nonce")
	m.mu.Unlock()

	resp := callback(t, app, q.Get("state"), "idp-code-email-2fa", cookie)
	if loc := resp.Header.Get("Location"); !strings.HasSuffix(loc, PathMfaVerify) {
		t.Fatalf("Google login redirect = %q, want suffix %q", loc, PathMfaVerify)
	}
	if len(f.sent) != 0 {
		t.Fatalf("expected 0 unsolicited messages for TOTP-preferred user, got %+v", f.sent)
	}
	cid := challengeOf(t, resp)

	// 2. GET /v1/iam/mfa/challenge lists both app and email (email unsent).
	chReq := jsonReq("GET", PathMfaChallenge, nil)
	chReq.Header.Set("Cookie", challengeCookie+"="+cid)
	_, chBody := do(t, app, chReq)
	cm := decode(t, chBody)
	if cm["status"] != "ok" {
		t.Fatalf("GET %s failed: %#v", PathMfaChallenge, cm)
	}
	dataMap, _ := cm["data"].(map[string]any)
	rawFactors, _ := dataMap["factors"].([]any)
	sawApp, sawEmail := false, false
	for _, rf := range rawFactors {
		fm, _ := rf.(map[string]any)
		switch fm["mfaType"] {
		case factor.App:
			sawApp = true
		case factor.Email:
			sawEmail = true
			if fm["sent"] == true {
				t.Fatalf("email factor should be on-demand (sent=false), got %#v", fm)
			}
		}
	}
	if !sawApp || !sawEmail {
		t.Fatalf("expected both app and email offered after social login, got %#v", rawFactors)
	}

	// 3. POST /v1/iam/mfa/send {mfaType: "email"} delivers confirmation code to a@hanzo.ai.
	sendReq := jsonReq("POST", PathMfaSend, map[string]string{"mfaType": factor.Email})
	sendReq.Header.Set("Cookie", challengeCookie+"="+cid)
	_, sendBody := do(t, app, sendReq)
	if sm := decode(t, sendBody); sm["status"] != "ok" {
		t.Fatalf("POST %s email failed: %#v", PathMfaSend, sm)
	}
	if len(f.sent) != 1 || f.sent[0].Channel != otp.Email || f.sent[0].To != "a@hanzo.ai" {
		t.Fatalf("expected 1 confirmation email to a@hanzo.ai, got %+v", f.sent)
	}
	emailCode := codeIn(t, f.sent[0].Body)

	// 4. Answering /v1/iam/oauth/federation/mfa with the email confirmation code succeeds!
	finReq := jsonReq("POST", PathFederationMfa, map[string]string{
		"mfaType": factor.Email, "passcode": emailCode,
	})
	finReq.Header.Set("Cookie", challengeCookie+"="+cid)
	_, finBody := do(t, app, finReq)
	fm := decode(t, finBody)
	if fm["status"] != "ok" {
		t.Fatalf("Google+email 2FA resume failed: %#v", fm)
	}
	rurl, _ := fm["data"].(string)
	cb, _ := url.Parse(rurl)
	if !strings.HasPrefix(rurl, testRedirect) || cb.Query().Get("code") == "" {
		t.Fatalf("expected RP redirect with code, got %q", rurl)
	}

	// 5. Email-link/email-code sign-in MUST still exclude email from NextMfa.
	age(t, db, time.Minute)
	if err := otp.Issue(context.Background(), db, "hanzo", "a@hanzo.ai", "", userRow(t, db, "antje"), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, elBody := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "a@hanzo.ai", "code": f.newest(t),
		"type": "code", "clientId": "webapp", "redirectUri": testRedirect,
	}))
	elm := decode(t, elBody)
	if elm["status"] != "ok" || elm["data"] != NextMfa {
		t.Fatalf("email-link login = %#v, want NextMfa", elm)
	}
	if offered, ok := elm["data2"].([]any); ok {
		for _, item := range offered {
			if im, _ := item.(map[string]any); im["mfaType"] == factor.Email {
				t.Fatalf("email-link login must never offer email as its own second factor: %#v", offered)
			}
		}
	}
}

func mintTestSessionCookie(t *testing.T, db orm.DB, owner, name, appName string) string {
	t.Helper()
	// Use a temporary fiber app just to mint a real signed session cookie.
	tmpApp := newApp(t, db)
	// Only one of the platform's own applications opens a session with a code.
	a, err := orm.Get[schema.Application](db, "admin/"+appName)
	if err != nil {
		t.Fatal(err)
	}
	a.Platform = true
	if err := a.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	codeRow, err := MintCode(a, owner+"/"+name, "openid", pkce.Challenge(signinVerifier), "S256", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PersistToken(context.Background(), db, codeRow); err != nil {
		t.Fatal(err)
	}
	resp, _ := do(t, tmpApp, jsonReq("POST", PathSignin, map[string]string{"code": codeRow.Code, "client_id": a.ClientId, "code_verifier": signinVerifier}))
	for _, ck := range resp.Cookies() {
		if ck.Name == sessions.CookieName && ck.Value != "" {
			return ck.Name + "=" + ck.Value
		}
	}
	t.Fatal("failed to mint test session cookie")
	return ""
}
