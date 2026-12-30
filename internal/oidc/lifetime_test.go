// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/url"
	"testing"
	"time"

	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/store"
)

// at runs the rest of the test at one settable moment, and returns the setter.
func at(t *testing.T, start time.Time) func(time.Duration) {
	t.Helper()
	prior, now := nowFunc, start
	nowFunc = func() time.Time { return now }
	t.Cleanup(func() { nowFunc = prior })
	return func(after time.Duration) { now = start.Add(after) }
}

// enter finishes a browser sign-in that asks for lifetime.
func enter(t *testing.T, app *zip.App, clientID, lifetime string) map[string]any {
	t.Helper()
	verifier := "verifier-abcdefghijklmnopqrstuvwxyz-0123456789"
	params := loginParams(clientID, "openid offline_access")
	params["codeChallenge"] = pkce.Challenge(verifier)
	params["codeChallengeMethod"] = "S256"
	code, _, _ := loginForCode(t, app, params)
	resp, tok := exchangeCode(t, app, url.Values{
		"code": {code}, "client_id": {clientID}, "redirect_uri": {testRedirect},
		"code_verifier": {verifier}, "lifetime": {lifetime},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("sign-in: %d %v", resp.StatusCode, tok)
	}
	return tok
}

// life is the expires_in of a token answer, in seconds.
func life(tok map[string]any) int {
	n, _ := tok["expires_in"].(float64)
	return int(n)
}

// A sign-in that asks for ninety minutes ends after ninety minutes. Renewing works
// until then, shortens with the time left, and never moves the end.
func TestLifetime_EndsTheSignIn(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	after := at(t, time.Now())

	tok := enter(t, app, "pub", "5400")
	if got := life(tok); got != 3600 {
		t.Fatalf("access token lives %ds, want the application's own 3600", got)
	}
	after(time.Hour)
	status, tok := refresh(t, app, "pub", tok["refresh_token"].(string), nil)
	if status != 200 || life(tok) != 1800 {
		t.Fatalf("renewed at one hour: %d, %ds left, want 200 and 1800", status, life(tok))
	}
	after(80 * time.Minute)
	status, tok = refresh(t, app, "pub", tok["refresh_token"].(string), url.Values{"lifetime": {"86400"}})
	if status != 200 || life(tok) != 600 {
		t.Fatalf("renewed at eighty minutes: %d, %ds left, want 200 and 600", status, life(tok))
	}
	after(90 * time.Minute)
	if status, body := refresh(t, app, "pub", tok["refresh_token"].(string), nil); status != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("renewed at the end: %d %v, want 400 invalid_grant", status, body)
	}
}

// Asking can only shorten. More than the application allows, however large, or
// nothing readable, leaves its lifetimes as they are.
func TestLifetime_NeverLengthens(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")

	for _, asked := range []string{"8640000", "18446744074", "0", "-1", "week", ""} {
		t.Run(asked, func(t *testing.T) {
			after := at(t, time.Now())
			tok := enter(t, app, "pub", asked)
			if got := life(tok); got != 3600 {
				t.Errorf("access token lives %ds, want 3600", got)
			}
			after(23 * time.Hour)
			if status, body := refresh(t, app, "pub", tok["refresh_token"].(string), nil); status != 200 {
				t.Fatalf("renewed inside the refresh lifetime: %d %v", status, body)
			}
			after(25 * time.Hour)
			if status, _ := refresh(t, app, "pub", tok["refresh_token"].(string), nil); status != 400 {
				t.Fatalf("a refresh token past the application's lifetime answered %d, want 400", status)
			}
		})
	}
}

// The end is on the stored row too, so a listing says when the sign-in really
// stops, and the password grant takes the same request.
func TestLifetime_IsStored(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret"})
	seedUser(t, db, "alice", "alice@hanzo.ai", "correct horse")
	at(t, time.Now())

	resp, tok := postToken(t, app, url.Values{
		"grant_type": {"password"}, "client_id": {"hanzo-console"}, "client_secret": {"top-secret"},
		"username": {"alice@hanzo.ai"}, "password": {"correct horse"}, "lifetime": {"5400"},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("password sign-in: %d %v", resp.StatusCode, tok)
	}
	row, err := store.GetTokenByRefreshHash(tctx(), db, hashToken(tok["refresh_token"].(string)))
	if err != nil || row == nil {
		t.Fatalf("stored row: %v, %v", row, err)
	}
	if want := nowFunc().Unix() + 5400; row.EndsAt != want || row.RefreshExpireIn != want {
		t.Errorf("ends %d, refresh ends %d, want both %d", row.EndsAt, row.RefreshExpireIn, want)
	}
}

// On a renewal the request is about the one token it returns: the next renewal is
// back to the application's lifetime.
func TestLifetime_OfOneRenewal(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")

	tok := grantViaPKCE(t, app, "pub", "openid offline_access")
	status, tok := refresh(t, app, "pub", tok["refresh_token"].(string), url.Values{"lifetime": {"60"}})
	if status != 200 || life(tok) != 60 {
		t.Fatalf("renewal asking for a minute: %d, %ds", status, life(tok))
	}
	status, tok = refresh(t, app, "pub", tok["refresh_token"].(string), nil)
	if status != 200 || life(tok) != 3600 {
		t.Fatalf("the next renewal: %d, %ds, want 200 and 3600", status, life(tok))
	}
}

// A device's sign-in and a program's own token take the same request.
func TestLifetime_DeviceAndProgram(t *testing.T) {
	app, db := newServer(t)
	seedDeviceApp(t, db, "hanzo-app")
	seedApp(t, db, appOpts{clientID: "job", secret: "s3cret", grants: machineGrants})
	after := at(t, time.Now())

	_, asked := requestDevice(t, app, "hanzo-app", "openid profile")
	approveAs(t, app, "hanzo", "alice", asked["user_code"].(string))
	resp, tok := postToken(t, app, url.Values{
		"grant_type": {deviceGrant}, "client_id": {"hanzo-app"},
		"device_code": {asked["device_code"].(string)}, "lifetime": {"600"},
	})
	if resp.StatusCode != 200 || life(tok) != 600 {
		t.Fatalf("device sign-in: %d, %ds, want 200 and 600: %v", resp.StatusCode, life(tok), tok)
	}
	after(10 * time.Minute)
	if status, _ := refresh(t, app, "hanzo-app", tok["refresh_token"].(string), nil); status != 400 {
		t.Fatalf("a device renewed at its end: %d, want 400", status)
	}

	resp, tok = postToken(t, app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"job"}, "client_secret": {"s3cret"}, "lifetime": {"120"},
	})
	if resp.StatusCode != 200 || life(tok) != 120 {
		t.Fatalf("a program's token: %d, %ds, want 200 and 120: %v", resp.StatusCode, life(tok), tok)
	}
}

// A token exchanged for one from a shortened sign-in ends no later than it.
func TestLifetime_SurvivesExchange(t *testing.T) {
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "hanzo-console")
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret"})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	after := at(t, time.Now().Truncate(time.Second))
	end := nowFunc().Add(600 * time.Second)

	subject, _ := enter(t, app, "pub", "600")["access_token"].(string)
	after(100 * time.Second)
	status, tok := exchange(t, app, "hanzo-console", "top-secret", url.Values{"subject_token": {subject}})
	if status != 200 || life(tok) != 500 {
		t.Fatalf("exchange: %d, %ds, want 200 and 500: %v", status, life(tok), tok)
	}
	access, _ := tok["access_token"].(string)
	claims, err := verifyToken(tctx(), db, access)
	if err != nil {
		t.Fatalf("exchanged token does not verify: %v", err)
	}
	if claims.ExpiresAt.After(end) {
		t.Errorf("exchanged token ends %v, after the sign-in's %v", claims.ExpiresAt, end)
	}
}
