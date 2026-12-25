// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"net/url"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

// A grant the store could not decide is 503, to be tried again, and spends
// nothing: the same code and the same refresh token work once the store answers,
// and the repeat is not taken for a replay.
func TestAnUndecidedGrantSpendsNothing(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, grants: []string{"authorization_code", "refresh_token", "client_credentials", "password"}})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "token-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	// undecided drives form once with each kind of read refused.
	undecided := func(path string, form url.Values, kinds ...string) {
		t.Helper()
		for _, kind := range kinds {
			db.Fail(kind, "", 0, errors.New("store down"))
			resp, raw := do(t, app, formReq("POST", path, form))
			body := decode(t, raw)
			if db.Failed() == 0 || resp.StatusCode != 503 || body["error"] != "temporarily_unavailable" || resp.Header.Get("Retry-After") == "" {
				t.Errorf("%s %s without %s: %d %v Retry-After %q (%d reads refused)", path, form.Get("grant_type"), kind,
					resp.StatusCode, body, resp.Header.Get("Retry-After"), db.Failed())
			}
		}
		db.Fail("", "", 0, nil)
	}
	answered := func(path string, form url.Values) map[string]any {
		t.Helper()
		resp, raw := do(t, app, formReq("POST", path, form))
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s with the store back: %d %s", path, form.Get("grant_type"), resp.StatusCode, raw)
		}
		return decode(t, raw)
	}
	with := func(grant string, pairs ...string) url.Values {
		form := url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}
		if grant != "" {
			form.Set("grant_type", grant)
		}
		for i := 0; i < len(pairs); i += 2 {
			form.Set(pairs[i], pairs[i+1])
		}
		return form
	}

	code, resp, body := loginForCode(t, app, loginParams("conf", "openid profile"))
	if code == "" {
		t.Fatalf("no code: %d %s", resp.StatusCode, body)
	}
	exchangeForm := with("authorization_code", "code", code, "redirect_uri", testRedirect)
	undecided(PathToken, exchangeForm, "token", "application", "cert", "user")
	held := answered(PathToken, exchangeForm)["refresh_token"].(string)

	rotate := with("refresh_token", "refresh_token", held)
	undecided(PathToken, rotate, "token", "application", "cert", "user")
	next := answered(PathToken, rotate)
	successor := with("refresh_token", "refresh_token", next["refresh_token"].(string))
	last := answered(PathToken, successor)

	undecided(PathToken, with("client_credentials"), "application", "cert", "membership")
	answered(PathToken, with("client_credentials"))
	password := with("password", "username", "alice", "password", "pw")
	undecided(PathToken, password, "application", "user", "organization", "cert")
	answered(PathToken, password)

	access := last["access_token"].(string)
	undecided(PathIntrospect, with("", "token", access), "application", "token", "cert")
	if answered(PathIntrospect, with("", "token", access))["active"] != true {
		t.Error("the token is not active once the store answers")
	}
	// A revocation that did not happen is not reported as done.
	live := with("", "token", last["refresh_token"].(string))
	undecided(PathRevoke, live, "application", "token")
	answered(PathRevoke, live)
	if resp, raw := do(t, app, formReq("POST", PathToken, with("refresh_token", "refresh_token", last["refresh_token"].(string)))); resp.StatusCode != 400 {
		t.Errorf("the revoked refresh token: %d %s", resp.StatusCode, raw)
	}
}
