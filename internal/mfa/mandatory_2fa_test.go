// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package mfa_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/cred"
	"hanzo.ai/iam/internal/mfa"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/testhttp"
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

func seedPasswordUser(t *testing.T, db orm.DB, owner, name, pw string, isAdmin bool) {
	t.Helper()
	hash, err := cred.Hash(pw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	u := orm.New[schema.User](db)
	u.Owner = owner
	u.Name = name
	u.Type = "normal-user"
	u.Email = name + "@" + owner + ".test"
	u.IsAdmin = isAdmin
	u.PasswordHash = hash
	u.PasswordType = cred.TypeArgon2id
	u.SetId(owner + "/" + name)
	if err := u.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed user %s/%s: %v", owner, name, err)
	}
}

func seedOrgApp(t *testing.T, db orm.DB, org, clientID string) {
	t.Helper()
	o := orm.New[schema.Organization](db)
	o.Owner = "admin"
	o.Name = org
	o.SetId("admin/" + org)
	_ = o.CreateCtx(context.Background())

	a := orm.New[schema.Application](db)
	a.Owner = "admin"
	a.Name = clientID
	a.Organization = org
	a.ClientId = clientID
	a.ClientSecret = "secret-" + clientID
	a.EnablePassword, a.Platform = true, true
	a.Cert = signingKid
	a.RedirectUris = []string{"https://app.hanzo.ai/cb"}
	a.SetId("admin/" + clientID)
	if err := a.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed app %s: %v", clientID, err)
	}
}

func countTokens(t *testing.T, db orm.DB) int {
	t.Helper()
	n, err := orm.TypedQuery[schema.Token](db).Count(context.Background())
	if err != nil {
		t.Fatalf("count tokens: %v", err)
	}
	return n
}

// TestMandatory2FA_EnrollChallengeEndToEnd exercises the complete non-lockout
// mandatory 2FA onboarding ceremony through the real Guard + OIDC + MFA router
// with IAM_REQUIRE_2FA_ORGS unset (testing the fail-closed "admin,hanzo" default
// even when Organization.MfaItems is empty/null).
func TestMandatory2FA_EnrollChallengeEndToEnd(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)
	seedOrgApp(t, h.db, "admin", "admin-app")
	seedOrgApp(t, h.db, "hanzo", "hanzo-app")
	seedPasswordUser(t, h.db, "admin", "z", "StrongPass!2026", true)
	seedPasswordUser(t, h.db, "admin", "a", "StrongPass!2026", true)

	// 1. Primary login for admin/z (zero 2FA enrolled) MUST return RequiredMfa
	// with a scoped enrollment challenge, and mint ZERO tokens and ZERO session.
	loginBody := `{"organization":"admin","username":"z","password":"StrongPass!2026","type":"code","clientId":"admin-app","redirectUri":"https://app.hanzo.ai/cb"}`
	req := httptest.NewRequest("POST", oidc.PathLogin, strings.NewReader(loginBody))
	req.Host = "hanzo.id"
	req.Header.Set("Content-Type", "application/json")
	resp, err := testhttp.Do(h.app, req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var loginEnv map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&loginEnv)
	_ = resp.Body.Close()

	if loginEnv["status"] != "ok" || loginEnv["data"] != oidc.RequiredMfa {
		t.Fatalf("login = %#v, want status=ok data=RequiredMfa", loginEnv)
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "__Host-hanzo_session" {
			t.Fatal("login set a full session cookie before 2FA enrollment completed")
		}
	}
	if n := countTokens(t, h.db); n != 0 {
		t.Fatalf("%d token(s) minted before 2FA enrollment", n)
	}
	d2, ok := loginEnv["data2"].(map[string]any)
	if !ok {
		t.Fatalf("expected data2 enrollment challenge metadata, got %#v", loginEnv["data2"])
	}
	enrollToken, _ := d2["challenge"].(string)
	if enrollToken == "" {
		t.Fatalf("expected non-empty enrollment challenge token in data2: %#v", d2)
	}

	// 2. Scope isolation: the enrollment token MUST be rejected everywhere except
	// POST /v1/iam/mfa/setup/{initiate,enable} for self.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/v1/iam/users?owner=admin"},
		{"DELETE", mfa.Path},
		{"POST", mfa.PathPreferred},
	} {
		st, _ := h.do(t, tc.method, tc.path, enrollToken, `{}`)
		if st != 401 {
			t.Errorf("%s %s with enrollment token -> HTTP %d, want 401", tc.method, tc.path, st)
		}
	}
	// GET /v1/iam/account must treat the enrollment token as signed out.
	_, accEnv := h.do(t, "GET", "/v1/iam/account", enrollToken, "")
	if accEnv["status"] == "ok" {
		t.Fatalf("GET /v1/iam/account accepted enrollment token as full session: %#v", accEnv)
	}
	// Cannot target another user even on initiate.
	if st, _ := h.do(t, "POST", mfa.PathInitiate, enrollToken, `{"owner":"admin","name":"a"}`); st != 403 {
		t.Fatalf("enrollment token targeting another user -> HTTP %d, want 403", st)
	}
	// Cannot enroll email MFA to satisfy mandatory strong 2FA.
	if st, m := h.do(t, "POST", mfa.PathInitiate, enrollToken, `{"mfaType":"email"}`); st != 400 || m["status"] != "error" {
		t.Fatalf("enrollment token enrolling email -> HTTP %d body=%#v, want 400 error", st, m)
	}
	// Cannot skip enrollment and finish login early.
	if _, m := h.do(t, "POST", oidc.PathLogin, "", `{"type":"code","clientId":"admin-app","challenge":"`+enrollToken+`"}`); m["status"] != "error" {
		t.Fatalf("finishing login before enrolling must fail closed, got %#v", m)
	}
	if n := countTokens(t, h.db); n != 0 {
		t.Fatalf("%d token(s) minted before enrollment finished", n)
	}

	// 3. Initiate & enable TOTP using the scoped enrollment token.
	st, initEnv := h.do(t, "POST", mfa.PathInitiate, enrollToken, `{"mfaType":"app"}`)
	if st != 200 || initEnv["status"] != "ok" {
		t.Fatalf("initiate with enroll token: status=%d body=%#v", st, initEnv)
	}
	secret := dataString(initEnv, "secret")
	if secret == "" {
		t.Fatalf("initiate returned no TOTP secret: %#v", initEnv)
	}

	st, enEnv := h.do(t, "POST", mfa.PathEnable, enrollToken, `{"mfaType":"app","secret":"`+secret+`","passcode":"`+totpNow(t, secret)+`"}`)
	if st != 200 || enEnv["status"] != "ok" {
		t.Fatalf("enable with enroll token: status=%d body=%#v", st, enEnv)
	}

	// 4. Now finishing login with the completed enrollment challenge mints the
	// authorization code and opens the session.
	_, finEnv := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+enrollToken+`"}`)
	if finEnv["status"] != "ok" {
		t.Fatalf("finish login after enrollment failed: %#v", finEnv)
	}
	code, _ := finEnv["data"].(string)
	if code == "" || code == oidc.RequiredMfa || code == oidc.NextMfa {
		t.Fatalf("expected authorization code after enrollment, got %#v", finEnv["data"])
	}
	if n := countTokens(t, h.db); n != 1 {
		t.Fatalf("expected 1 minted token row after enrollment, got %d", n)
	}

	// 5. Replaying the spent enrollment challenge MUST fail closed.
	if _, replay := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+enrollToken+`"}`); replay["status"] != "error" {
		t.Fatalf("spent enrollment challenge replayed: %#v", replay)
	}
}

// TestMandatory2FA_CannotDisableLastFactor verifies that users in admin/hanzo
// (or any org with MfaItems Rule=Required) cannot disable or delete their last
// 2FA factor, while optional orgs remain free to disable MFA.
func TestMandatory2FA_CannotDisableLastFactor(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)

	// admin/root enrolls TOTP.
	root := h.token(t, "admin/root")
	_, m := h.do(t, "POST", mfa.PathInitiate, root, `{}`)
	secret := dataString(m, "secret")
	if st, m := h.do(t, "POST", mfa.PathEnable, root, `{"secret":"`+secret+`","passcode":"`+totpNow(t, secret)+`"}`); st != 200 || m["status"] != "ok" {
		t.Fatalf("enable root TOTP: status=%d body=%#v", st, m)
	}

	// Disabling own last factor (even with force=true) MUST return 409 Conflict.
	for _, body := range []string{`{}`, `{"mfaType":"app"}`, `{"mfaType":"app","force":true}`} {
		st, dm := h.do(t, "DELETE", mfa.Path, root, body)
		if st != 409 || dm["status"] != "error" {
			t.Fatalf("DELETE /v1/iam/mfa (%s) for admin/root -> status=%d body=%#v, want 409 error", body, st, dm)
		}
	}
	u, _ := store.GetUserByName(context.Background(), h.db, "admin", "root")
	if u.TotpSecret == "" {
		t.Fatal("admin/root TOTP secret was cleared despite 409 refusal")
	}

	// If admin/root ALSO has a WebAuthn passkey, disabling TOTP IS allowed,
	// and then deleting that last passkey MUST return 409 Conflict.
	pk := orm.New[schema.WebauthnCredential](h.db)
	pk.Owner = "admin"
	pk.Name = schema.CredentialName([]byte("root-key-1"))
	pk.User = "admin/root"
	pk.CredentialId = []byte("root-key-1")
	pk.SetId("admin/" + pk.Name)
	if err := pk.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed passkey: %v", err)
	}
	if st, dm := h.do(t, "DELETE", mfa.Path, root, `{"mfaType":"app"}`); st != 200 || dm["status"] != "ok" {
		t.Fatalf("disabling TOTP when passkey exists should succeed: status=%d body=%#v", st, dm)
	}
	if st, _ := h.do(t, "DELETE", "/v1/iam/webauthn-credentials/admin/"+pk.Name, root, ""); st != 409 {
		t.Fatalf("deleting last passkey in admin org -> status=%d, want 409", st)
	}

	// Regular org (acme) with MfaItems Required blocks disabling last factor too.
	seedUser(t, h.db, "acme", "carol", false)
	acmeOrg := orm.New[schema.Organization](h.db)
	acmeOrg.Owner, acmeOrg.Name = "admin", "acme"
	acmeOrg.MfaItems = []*schema.MfaItem{{Name: factor.App, Rule: "Required"}}
	acmeOrg.SetId("admin/acme")
	if err := acmeOrg.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed acme org: %v", err)
	}
	carol := h.token(t, "acme/carol")
	_, cm := h.do(t, "POST", mfa.PathInitiate, carol, `{}`)
	csec := dataString(cm, "secret")
	if st, em := h.do(t, "POST", mfa.PathEnable, carol, `{"secret":"`+csec+`","passcode":"`+totpNow(t, csec)+`"}`); st != 200 || em["status"] != "ok" {
		t.Fatalf("enable carol TOTP: status=%d body=%#v", st, em)
	}
	if st, dm := h.do(t, "DELETE", mfa.Path, carol, `{}`); st != 409 || dm["status"] != "error" {
		t.Fatalf("DELETE /v1/iam/mfa in org with MfaItems Required -> status=%d body=%#v, want 409", st, dm)
	}

	// Regular org WITHOUT MfaItems Required can freely disable TOTP.
	seedUser(t, h.db, "freeorg", "dave", false)
	dave := h.token(t, "freeorg/dave")
	_, dm := h.do(t, "POST", mfa.PathInitiate, dave, `{}`)
	dsec := dataString(dm, "secret")
	if st, em := h.do(t, "POST", mfa.PathEnable, dave, `{"secret":"`+dsec+`","passcode":"`+totpNow(t, dsec)+`"}`); st != 200 || em["status"] != "ok" {
		t.Fatalf("enable dave TOTP: status=%d body=%#v", st, em)
	}
	if st, rm := h.do(t, "DELETE", mfa.Path, dave, `{}`); st != 200 || rm["status"] != "ok" {
		t.Fatalf("DELETE /v1/iam/mfa in optional org -> status=%d body=%#v, want 200", st, rm)
	}
}

// TestMandatory2FA_NeedUpdatePasswordOnNextLogin verifies that an account
// flagged NeedUpdatePassword=true must enroll 2FA (if missing) AND set a fresh
// password via PUT /v1/iam/password before any authorization code is minted.
func TestMandatory2FA_NeedUpdatePasswordOnNextLogin(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)
	seedOrgApp(t, h.db, "hanzo", "hanzo-app")
	seedPasswordUser(t, h.db, "hanzo", "denis", "OldTempPass!1", false)

	u, _ := store.GetUserByName(context.Background(), h.db, "hanzo", "denis")
	u.NeedUpdatePassword = true
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatalf("set needUpdatePassword: %v", err)
	}

	// 1. Password login -> RequiredMfa (no 2FA yet).
	_, m := h.do(t, "POST", oidc.PathLogin, "", `{"organization":"hanzo","username":"denis","password":"OldTempPass!1","type":"code","clientId":"hanzo-app","redirectUri":"https://app.hanzo.ai/cb"}`)
	if m["data"] != oidc.RequiredMfa {
		t.Fatalf("step 1 = %#v, want RequiredMfa", m)
	}
	enrollToken := m["data2"].(map[string]any)["challenge"].(string)

	// 2. Enroll TOTP with scoped enrollment token.
	_, im := h.do(t, "POST", mfa.PathInitiate, enrollToken, `{"mfaType":"app"}`)
	sec := dataString(im, "secret")
	if st, em := h.do(t, "POST", mfa.PathEnable, enrollToken, `{"mfaType":"app","secret":"`+sec+`","passcode":"`+totpNow(t, sec)+`"}`); st != 200 || em["status"] != "ok" {
		t.Fatalf("enable TOTP: status=%d body=%#v", st, em)
	}

	// 3. Finishing enrollment diverts to NeedUpdatePassword — STILL zero tokens!
	_, pwGate := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+enrollToken+`"}`)
	if pwGate["status"] != "ok" || pwGate["data"] != oidc.NeedUpdatePassword {
		t.Fatalf("step 3 = %#v, want NeedUpdatePassword", pwGate)
	}
	if n := countTokens(t, h.db); n != 0 {
		t.Fatalf("%d token(s) minted before forced password update", n)
	}
	pwChallenge := pwGate["data2"].(map[string]any)["challenge"].(string)

	// Cannot bypass forced password change.
	if _, skip := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+pwChallenge+`"}`); skip["status"] != "error" {
		t.Fatalf("bypassing NeedUpdatePassword must fail, got %#v", skip)
	}

	// 4. Set fresh password via PUT /v1/iam/password using the scoped challenge.
	st, upd := h.do(t, "PUT", oidc.PathPassword, "", `{"challenge":"`+pwChallenge+`","password":"BrandNewStrong!2026"}`)
	if st != 200 || upd["status"] != "ok" {
		t.Fatalf("PUT /v1/iam/password: status=%d body=%#v", st, upd)
	}
	u, _ = store.GetUserByName(context.Background(), h.db, "hanzo", "denis")
	if u.NeedUpdatePassword {
		t.Fatal("NeedUpdatePassword was not cleared after password update")
	}

	// 5. Complete login with the password-change challenge -> code minted!
	_, done := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+pwChallenge+`"}`)
	if done["status"] != "ok" {
		t.Fatalf("finish login after password update failed: %#v", done)
	}
	code, _ := done["data"].(string)
	if code == "" || code == oidc.NeedUpdatePassword || code == oidc.RequiredMfa || code == oidc.NextMfa {
		t.Fatalf("expected authorization code, got %#v", done["data"])
	}
	if n := countTokens(t, h.db); n != 1 {
		t.Fatalf("expected 1 token row, got %d", n)
	}
}
