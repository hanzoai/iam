// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
	iamstore "hanzo.ai/iam/pkg/store"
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

// What a token says of its subject is read or there is no token: one minted
// without the memberships would lock the person out for its whole life.
func TestNoTokenWithoutItsMemberships(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, grants: []string{"authorization_code", "refresh_token", "password"}})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "identity-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	form := url.Values{"grant_type": {"password"}, "client_id": {"conf"}, "client_secret": {"s3cret"}, "username": {"alice"}, "password": {"pw"}, "scope": {"openid"}}
	_, raw := do(t, app, formReq("POST", PathToken, form))
	held := decode(t, raw)
	access, _ := held["access_token"].(string)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"conf"}, "client_secret": {"s3cret"}, "refresh_token": {held["refresh_token"].(string)}}
	for _, kind := range []string{"membership", "wallet"} {
		for _, f := range []url.Values{form, refresh} {
			db.Fail(kind, "", 0, errors.New("store down"))
			resp, body := do(t, app, formReq("POST", PathToken, f))
			if db.Failed() == 0 || resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
				t.Errorf("%s without %s: %d %s", f.Get("grant_type"), kind, resp.StatusCode, body)
			}
		}
		db.Fail(kind, "", 0, errors.New("store down"))
		req := formReqNoBody("GET", PathUserInfo)
		req.Header.Set("Authorization", "Bearer "+access)
		if resp, body := do(t, app, req); db.Failed() == 0 || resp.StatusCode != 503 {
			t.Errorf("userinfo without %s: %d %s", kind, resp.StatusCode, body)
		}
	}
	db.Fail("", "", 0, nil)
	if resp, body := do(t, app, formReq("POST", PathToken, refresh)); resp.StatusCode != 200 {
		t.Errorf("healed: %d %s", resp.StatusCode, body)
	}
}

// A device code is not spent by a poll whose reads go unanswered.
func TestAnUncheckedPollKeepsItsDeviceCode(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "tv", grants: []string{deviceGrant}})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "device-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	_, raw := do(t, app, formReq("POST", PathDevice, url.Values{"client_id": {"tv"}, "scope": {"openid"}}))
	started := decode(t, raw)
	row, err := iamstore.GetTokenByCode(context.Background(), store, started["device_code"].(string))
	if err != nil || row == nil {
		t.Fatalf("device row: %v %s", err, raw)
	}
	row.User = "hanzo/alice"
	if err := iamstore.SaveToken(context.Background(), store, row); err != nil {
		t.Fatal(err)
	}
	poll := url.Values{"grant_type": {deviceGrant}, "client_id": {"tv"}, "device_code": {started["device_code"].(string)}}
	for _, kind := range []string{"application", "user", "cert", "membership"} {
		db.Fail(kind, "", 0, errors.New("store down"))
		resp, body := do(t, app, formReq("POST", PathToken, poll))
		if db.Failed() == 0 || resp.StatusCode != 503 {
			t.Errorf("poll without %s: %d %s", kind, resp.StatusCode, body)
		}
	}
	db.Fail("", "", 0, nil)
	if resp, body := do(t, app, formReq("POST", PathToken, poll)); resp.StatusCode != 200 {
		t.Errorf("healed: %d %s", resp.StatusCode, body)
	}
}
