// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package authz_test

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zap-proto.io/zip"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// session is a live browser session cookie for owner/name.
func (h *harness) session(t *testing.T, owner, name string) string {
	t.Helper()
	cert, err := store.PlatformSigningCert(context.Background(), h.db)
	if err != nil || cert == nil {
		t.Fatalf("signing cert: %v", err)
	}
	row := orm.New[schema.Session](h.db)
	row.SetId(owner + "/" + name + "/hanzo-test")
	row.Owner, row.Name, row.Application, row.SessionId = owner, name, "hanzo-test", []string{"sid-" + name}
	if err := row.Create(); err != nil {
		t.Fatal(err)
	}
	return sessions.CookieName + "=" + sessions.Issue(sessions.Cookie{Owner: owner, Name: name, Application: "hanzo-test", SID: "sid-" + name},
		sessions.SessionKey(cert.PrivateKey), time.Hour)
}

// visit sends a same-origin request carrying a bearer or a cookie.
func visit(t *testing.T, app *zip.App, method, path, bearer, cookie, body string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "hanzo.id"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "https://hanzo.id")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := testhttp.Do(app, req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Retry-After"), string(raw)
}

func faultyApp(t *testing.T) (*harness, *faultdb.DB, *zip.App) {
	t.Helper()
	h := newHarness(t)
	db := &faultdb.DB{DB: h.db}
	app := zip.New(zip.Config{AppName: "account-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(app, db)
	if err := app.Build(); err != nil {
		t.Fatalf("build: %v", err)
	}
	return h, db, app
}

// The routes that answer "who am I" never say "signed out" because the store did
// not answer: they are 503, to be tried again.
func TestAnUncheckedCallerIsNotSignedOut(t *testing.T) {
	h, db, app := faultyApp(t)
	bearer := h.token(t, "hanzo/boss")
	cookie := h.session(t, "hanzo", "alice")
	operator := h.impersonating(t, "root", "alice")

	routes := []struct{ method, path, body string }{
		{"GET", "/v1/iam/account", ""},
		{"GET", "/v1/iam/whoami", ""},
		{"GET", "/v1/iam/consent", ""},
		{"GET", "/v1/iam/linked-accounts", ""},
		{"PUT", "/v1/iam/consent", "{}"},
		{"PUT", "/v1/iam/account", "{}"},
		{"PUT", "/v1/iam/password", `{"oldPassword":"old-Passw0rd!","password":"new-Passw0rd!x","newPassword":"new-Passw0rd!x"}`},
		{"PUT", "/v1/iam/address", "{}"},
		{"PUT", "/v1/iam/terms", "{}"},
		{"POST", "/v1/iam/preferences", "{}"},
		{"POST", "/v1/iam/onboard", "{}"},
	}
	credentials := []struct {
		name, bearer, cookie, kind, value string
		spare                             int
	}{
		{"bearer, signing key", bearer, "", "cert", "", 0},
		{"bearer, subject", bearer, "", "user", "boss", 0},
		{"bearer, account", bearer, "", "user", "boss", 1},
		{"session, cookie key", "", cookie, "cert", "", 0},
		{"session, account", "", cookie, "user", "alice", 0},
	}
	for _, r := range routes {
		for _, c := range credentials {
			db.Fail(c.kind, c.value, c.spare, errors.New("store down"))
			status, after, body := visit(t, app, r.method, r.path, c.bearer, c.cookie, r.body)
			if db.Failed() == 0 {
				t.Errorf("%s %s, %s: the store was never refused", r.method, r.path, c.name)
			}
			if status != 503 || after == "" || !strings.Contains(body, "temporarily_unavailable") {
				t.Errorf("%s %s, %s: %d Retry-After %q %s", r.method, r.path, c.name, status, after, body)
			}
		}
	}

	db.Fail("user", "root", 0, errors.New("store down"))
	if status, after, body := visit(t, app, "GET", "/v1/iam/account", operator, "", ""); status != 503 || after == "" {
		t.Errorf("impersonation, operator: %d %q %s", status, after, body)
	}

	db.Fail("", "", 0, nil)
	if status, _, body := visit(t, app, "GET", "/v1/iam/account", bearer, "", ""); status != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("healed, bearer: %d %s", status, body)
	}
	if status, _, body := visit(t, app, "GET", "/v1/iam/account", "", cookie, ""); status != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("healed, session: %d %s", status, body)
	}
	if status, after, body := visit(t, app, "GET", "/v1/iam/account", "not-a-token", "", ""); status != 200 || after != "" || !strings.Contains(body, "please sign in first") {
		t.Errorf("bad token: %d %q %s", status, after, body)
	}
}

// The acts that take a bearer of their own answer 503 when it cannot be checked.
func TestAnUncheckedBearerIsNotRefused(t *testing.T) {
	h, db, app := faultyApp(t)
	row := orm.New[schema.Application](h.db)
	row.Owner, row.Name, row.ClientId, row.Organization, row.Cert, row.Platform = "admin", "console", "console", "hanzo", signingKid, true
	row.SetId("admin/console")
	if err := row.Create(); err != nil {
		t.Fatal(err)
	}
	root := signRS256(t, h.key, signingKid, map[string]any{
		"tokenType": "access-token", "iss": "https://hanzo.id", "aud": "hanzo-test", "azp": "console",
		"sub": "admin/root", "iat": time.Now().Add(-time.Minute).Unix(), "exp": future(),
	})

	acts := []struct {
		path, body string
		// platform acts also read the application the bearer was issued to.
		platform bool
	}{
		{"/v1/iam/impersonate", `{"target":"hanzo/alice","reason":"r","clientId":"console"}`, false},
		{"/v1/iam/assume", `{"org":"hanzo"}`, false},
		{"/v1/iam/release", `{}`, false},
		{"/v1/iam/charter", `{"owner":"hanzo","name":"alice","dryRun":true}`, true},
		{"/v1/iam/invitations/accept", `{"owner":"hanzo","code":"c"}`, true},
		{"/v1/iam/link", `{"provider":"p"}`, true},
	}
	for _, a := range acts {
		reads := []struct{ name, kind, value string }{{"signing key", "cert", ""}, {"subject", "user", "root"}}
		if a.platform {
			reads = append(reads, struct{ name, kind, value string }{"application", "application", "console"})
		}
		for _, read := range reads {
			db.Fail(read.kind, read.value, 0, errors.New("store down"))
			status, after, body := visit(t, app, "POST", a.path, root, "", a.body)
			if db.Failed() == 0 || status != 503 || after == "" || !strings.Contains(body, "temporarily_unavailable") {
				t.Errorf("%s, %s: %d Retry-After %q %s (%d reads refused)", a.path, read.name, status, after, body, db.Failed())
			}
		}
		db.Fail("", "", 0, nil)
		if status, _, body := visit(t, app, "POST", a.path, "not-a-token", "", a.body); status == 503 {
			t.Errorf("%s, bad token: %d %s", a.path, status, body)
		}
	}
}
