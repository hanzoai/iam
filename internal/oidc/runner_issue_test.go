// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Who holds a credential is listed to them, and who may ask for one is the person who just
// signed in through an application the deployment names.

// signedIn is a password sign-in of u at the web application, as its people make it: the
// access token and the refresh token the grant yielded.
func (r *runnerRig) signedIn(t *testing.T, u *schema.User) (access, refresh string) {
	t.Helper()
	resp, tok := postToken(t, r.app, url.Values{
		"grant_type": {"password"}, "client_id": {"hanzo-web"}, "client_secret": {"s3cret"},
		"username": {u.Email}, "password": {"pw"}, "scope": {"openid"},
	})
	access, _ = tok["access_token"].(string)
	refresh, _ = tok["refresh_token"].(string)
	if resp.StatusCode != 200 || access == "" || refresh == "" {
		t.Fatalf("sign in %s: %d %v", u.Email, resp.StatusCode, tok)
	}
	return access, refresh
}

// refreshed is the access token and refresh token a refresh yields.
func (r *runnerRig) refreshed(t *testing.T, refresh string) (access, next string) {
	t.Helper()
	resp, tok := postToken(t, r.app, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {"hanzo-web"}, "client_secret": {"s3cret"},
	})
	access, _ = tok["access_token"].(string)
	next, _ = tok["refresh_token"].(string)
	if resp.StatusCode != 200 || access == "" || next == "" {
		t.Fatalf("refresh: %d %v", resp.StatusCode, tok)
	}
	return access, next
}

// A person sees the credentials they hold, and those of the orgs they may hold one for: each
// with what a person asks of a list (its id, owner, label, application, issuer, dates, last
// use and state) and never the credential. A person who only belongs to an org sees none of
// its, and nobody sees another person's own.
func TestRunnerCredentialsAreListed(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	start := *clock
	alice := r.person(t, "acme", "alice", true, nil)
	erin := r.person(t, "hanzo", "erin", false, map[string]string{"acme": store.RoleAdmin})
	bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleMember})
	carol := r.person(t, "hanzo", "carol", false, nil)

	ci, ciCredential := r.held(t, alice, runnerOrgBody("acme"))
	*clock = clock.Add(time.Minute)
	short, _ := r.held(t, alice, runnerWith(runnerWith(runnerOrgBody("acme"), "ttl", "1m"), "name", "short"))
	*clock = clock.Add(time.Minute)
	laptop, _ := r.held(t, alice, runnerOwnBody())
	bobs, _ := r.held(t, bob, runnerOwnBody())
	status, tok := r.exchange(t, ciCredential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	*clock = clock.Add(time.Minute)
	if got := r.revoke(t, r.bearer(t, alice), laptop); got != 204 {
		t.Fatalf("revoke: %d", got)
	}

	// the issuer's own, and those of the org they administer, newest first
	status, items := r.list(t, r.bearer(t, alice))
	if status != 200 || len(items) != 3 {
		t.Fatalf("alice's list: %d %v", status, items)
	}
	for i, want := range []struct{ id, status, name, kind, owner string }{
		{laptop, "revoked", "laptop", "person", "acme/alice"},
		{short, "expired", "short", "org", "acme"},
		{ci, "live", "ci", "org", "acme"},
	} {
		got := items[i]
		if got["id"] != want.id || got["status"] != want.status || got["name"] != want.name || got["kind"] != want.kind ||
			got["for"] != want.owner || got["by"] != "acme/alice" || got["client"] != "hanzo-git" {
			t.Errorf("item %d = %v, want %+v", i, got, want)
		}
		for _, secret := range []string{"credential", "assertion", "secret", "token"} {
			if _, ok := got[secret]; ok {
				t.Errorf("item %d carries %q: %v", i, secret, got)
			}
		}
	}
	live := items[2]
	if live["created"] != start.UTC().Format(time.RFC3339) || live["expires"] != start.Add(168*time.Hour).UTC().Format(time.RFC3339) ||
		live["used"] != start.Add(2*time.Minute).UTC().Format(time.RFC3339) {
		t.Errorf("the live credential's dates are %v", live)
	}
	if _, ok := items[0]["used"]; ok {
		t.Errorf("a credential never exchanged names a last use: %v", items[0])
	}

	// an administrator of the org sees the org's, issued by another, and not that person's own
	if got := r.listed(t, erin); !slices.Equal(got, []string{short, ci}) {
		t.Errorf("erin lists %v, want the org's two", got)
	}
	// a member sees their own and none of the org's
	if got := r.listed(t, bob); !slices.Equal(got, []string{bobs}) {
		t.Errorf("bob lists %v, want his own", got)
	}
	// nobody's is an empty list, not a missing one
	empty := formReqNoBody("GET", PathCredentials)
	empty.Header.Set("Authorization", "Bearer "+r.bearer(t, carol))
	resp, raw := do(t, r.app, empty)
	if got, ok := decode(t, raw)["credentials"].([]any); resp.StatusCode != 200 || !ok || len(got) != 0 {
		t.Errorf("carol's list: %d %s", resp.StatusCode, raw)
	}

	// a list is no bearer's alone: it takes the person's own access token and no other
	if status, _ := r.list(t, ""); status != 401 {
		t.Errorf("a list with no bearer: %d", status)
	}
	if status, _ := r.list(t, tok["access_token"].(string)); status != 401 {
		t.Errorf("a list with a runner's token: %d", status)
	}
	// and any application of the platform's own may ask it, whatever the age of the sign-in
	stale := r.tokenFor(t, r.console, alice, nil, 0)
	if status, items := r.list(t, stale); status != 200 || len(items) != 3 {
		t.Errorf("a list through an application that issues none: %d %v", status, items)
	}
	// the sign-in of an application a tenant registered is nobody's to ask it
	if status, _ := r.list(t, r.tokenFor(t, r.tenantClient(t), alice, nil, clock.Unix())); status != 403 {
		t.Errorf("a list through a tenant's application: %d", status)
	}

	// every act of a person's own is on the trail under the org they hold it in
	for _, row := range r.audit(t, schema.ActionRunnerIssue) {
		if row.User == "hanzo/bob" && (row.Organization != "hanzo" || row.Owner != "hanzo") {
			t.Errorf("bob's own credential is filed under %q/%q", row.Owner, row.Organization)
		}
	}
	if rows := r.audit(t, schema.ActionRunnerRevoke); len(rows) != 1 || rows[0].User != "acme/alice" || rows[0].Organization != "acme" {
		t.Errorf("the revocation's trail: %+v", rows)
	}
}

// The application a person signed in through is held to what it is for: one the deployment
// names issues, any platform application of the platform's own lists and revokes, and the
// deployment naming none issues nothing at all.
func TestRunnerCredentialIssuersAreTheOnesListed(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	id, _ := r.held(t, alice, runnerOrgBody("acme"))
	console := r.tokenFor(t, r.console, alice, nil, clock.Unix())

	if status, got := r.issue(t, console, runnerOrgBody("acme")); status != 403 || runnerWhyOf(got) != "this application may not issue runner credentials" {
		t.Errorf("a console's fresh sign-in issues: %d %v", status, got)
	}
	if status, items := r.list(t, console); status != 200 || len(items) != 1 {
		t.Errorf("a console lists: %d %v", status, items)
	}
	if got := r.revoke(t, console, id); got != 204 {
		t.Errorf("a console revokes: %d", got)
	}

	// naming none, nobody issues, and what was issued is still listed and revoked
	t.Setenv(envRunnerIssuers, "")
	if status, got := r.issue(t, r.bearer(t, alice), runnerOrgBody("acme")); status != 403 || runnerWhyOf(got) != "this application may not issue runner credentials" {
		t.Errorf("with no issuer named: %d %v", status, got)
	}
	if status, items := r.list(t, r.bearer(t, alice)); status != 200 || len(items) != 1 || items[0]["status"] != "revoked" {
		t.Errorf("a list with no issuer named: %d %v", status, items)
	}
}

// A credential is asked for within ten minutes of a sign-in, and a refresh does not make
// the sign-in newer: the access token that outlives it by an hour asks for no credential
// that outlives it by a week.
func TestRunnerCredentialIsIssuedToTheRecentSignInOnly(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "hanzo", "alice", false, nil)
	signIn := "sign in again: a runner credential is issued within 10 minutes of a sign-in"

	access, refresh := r.signedIn(t, alice)
	if status, got := r.issue(t, access, runnerOwnBody()); status != 200 {
		t.Fatalf("issue at the sign-in: %d %v", status, got)
	}
	*clock = clock.Add(8 * time.Minute)
	access, refresh = r.refreshed(t, refresh)
	if status, got := r.issue(t, access, runnerOwnBody()); status != 200 {
		t.Fatalf("issue eight minutes on, through a refresh: %d %v", status, got)
	}

	*clock = clock.Add(4 * time.Minute)
	access, refresh = r.refreshed(t, refresh)
	resp, got := r.issueResp(t, access, runnerOwnBody())
	if resp.StatusCode != 401 || runnerErrorOf(got) != "insufficient_user_authentication" || runnerWhyOf(got) != signIn {
		t.Fatalf("issue twelve minutes on, through a refresh: %d %v", resp.StatusCode, got)
	}
	if challenge := resp.Header.Get("WWW-Authenticate"); challenge != `Bearer error="insufficient_user_authentication", error_description="sign in again", max_age="600"` {
		t.Errorf("the challenge is %q", challenge)
	}
	// a refresh again, however often, never makes the sign-in newer
	access, _ = r.refreshed(t, refresh)
	if status, got := r.issue(t, access, runnerOwnBody()); status != 401 || runnerErrorOf(got) != "insufficient_user_authentication" {
		t.Errorf("issue after a second refresh: %d %v", status, got)
	}
	// what the challenge asks for is a sign-in
	access, _ = r.signedIn(t, alice)
	if status, got := r.issue(t, access, runnerOwnBody()); status != 200 {
		t.Errorf("issue after a new sign-in: %d %v", status, got)
	}
}

// Every door a sign-in comes through dates it: the code a login mints carries when the
// person proved who they are, and a code minted for a session that answered carries the
// date of the sign-in the session records, or none. A grant that records none issues nothing.
func TestTheSignInIsDatedByTheGrantThatMadeIt(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	r.person(t, "hanzo", "alice", false, nil)
	signIn := "sign in again: a runner credential is issued within 10 minutes of a sign-in"

	redeem := func(authTime int64) string {
		t.Helper()
		code, err := MintFor(tctx(), r.db, r.web, "hanzo/alice", Mint{Type: "code", RedirectUri: testRedirect, Scope: "openid", AuthTime: authTime})
		if err != nil || code == "" {
			t.Fatalf("mint: %q %v", code, err)
		}
		resp, tok := exchangeCode(t, r.app, url.Values{
			"code": {code}, "client_id": {"hanzo-web"}, "client_secret": {"s3cret"}, "redirect_uri": {testRedirect},
		})
		access, _ := tok["access_token"].(string)
		if resp.StatusCode != 200 || access == "" {
			t.Fatalf("redeem: %d %v", resp.StatusCode, tok)
		}
		return access
	}
	now := clock.Unix()
	for name, tc := range map[string]struct {
		at     int64
		status int
	}{
		"a sign-in now":               {now, 200},
		"a sign-in nine minutes ago":  {now - 540, 200},
		"a sign-in an hour ago":       {now - 3600, 401},
		"a session that records none": {0, 401},
	} {
		status, got := r.issue(t, redeem(tc.at), runnerOwnBody())
		if status != tc.status || (tc.status == 401 && (runnerErrorOf(got) != "insufficient_user_authentication" || runnerWhyOf(got) != signIn)) {
			t.Errorf("%s: %d %v, want %d", name, status, got, tc.status)
		}
	}

	// the login that proves the password is a sign-in now, and its code says so
	code, resp, body := loginForCode(t, r.app, map[string]string{
		"organization": "hanzo", "username": "alice", "password": "pw", "clientId": "hanzo-web",
		"redirectUri": testRedirect, "scope": "openid", "nonce": "n",
	})
	if code == "" {
		t.Fatalf("login: %d %s", resp.StatusCode, body)
	}
	_, tok := exchangeCode(t, r.app, url.Values{
		"code": {code}, "client_id": {"hanzo-web"}, "client_secret": {"s3cret"}, "redirect_uri": {testRedirect},
	})
	if status, got := r.issue(t, tok["access_token"].(string), runnerOwnBody()); status != 200 {
		t.Errorf("issue after a login: %d %v", status, got)
	}
}

// A credential asked for without a ttl lasts a day, and one asked for the bound lasts the
// week it is held to and no longer.
func TestRunnerCredentialLivesADayOrAsAskedUpToAWeek(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)

	for name, tc := range map[string]struct {
		ttl  any
		life time.Duration
	}{
		"none":       {nil, 24 * time.Hour},
		"a minute":   {"1m", time.Minute},
		"the bound":  {"168h", 168 * time.Hour},
		"in minutes": {"10080m", 168 * time.Hour},
	} {
		status, got := r.issue(t, r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", tc.ttl))
		if status != 200 {
			t.Errorf("%s: %d %v", name, status, got)
			continue
		}
		if expires, err := time.Parse(time.RFC3339, got["expires"].(string)); err != nil || !expires.Equal(clock.Add(tc.life)) {
			t.Errorf("%s: expires %v (%v), want %v on", name, got["expires"], err, tc.life)
		}
	}
}
