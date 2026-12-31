// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A code after a sign-in with Google or GitHub is minted under the rules every other code
// is: how somebody proved who they are does not change where they may be sent.

// gate is a flag source that answers everybody alike.
type gate bool

func (g gate) On(context.Context, string, string, string) (bool, error) { return bool(g), nil }

// A site that is not open to somebody is not open to them through a provider either.
func TestFederation_AGatedSiteIsGatedHoweverOneSignsIn(t *testing.T) {
	for _, open := range []bool{false, true} {
		app, db := newServer(t)
		seedApp(t, db, appOpts{clientID: "webapp", signup: true, redirectURIs: []string{botRedirect}})
		m := newMockGitHub(t)
		seedGitHubProvider(t, db, "webapp", m)
		BindBetaGate(gate(open))
		t.Cleanup(func() { BindBetaGate(nil) })

		q := url.Values{"response_type": {"code"}, "client_id": {"webapp"}, "redirect_uri": {botRedirect}, "scope": {"openid"}, "state": {fedAppState},
			"code_challenge": {pkce.Challenge(fedVerifier)}, "code_challenge_method": {"S256"}, "provider": {fedProvGitHub}}
		resp, _ := do(t, app, formReqNoBody("GET", PathAuthorize+"?"+q.Encode()))
		at, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || !at.IsAbs() {
			t.Fatalf("begin: %d %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		loc := mustQuery(t, requireRedirect(t, callback(t, app, at.Query().Get("state"), "gh-code-1", cookieKV(resp.Header.Get("Set-Cookie"))), botRedirect))
		if got := loc.Get("code") != ""; got != open {
			t.Errorf("open to them %v: sent there with a code %v (error %q)", open, got, loc.Get("error"))
		}
		if !open && loc.Get("error") != "access_denied" {
			t.Errorf("the refusal reads %q", loc.Get("error"))
		}
	}
}

// The rules both mints ask, one by one.
func TestMayMint_HoldsACodeToEveryRule(t *testing.T) {
	_, db := newServer(t)
	a := seedApp(t, db, appOpts{clientID: "webapp", redirectURIs: []string{testRedirect, botRedirect}})
	seedUserInOrg(t, db, "hanzo", "alice", "alice@hanzo.example", "pw")
	seedUserInOrg(t, db, "elsewhere", "kim", "kim@elsewhere.example", "pw")
	seedUserInOrg(t, db, "admin", "root", "root@hanzo.example", "pw")
	bindFake(t, &fakeBetaGate{on: map[string]bool{}})
	good := fedResumeParams{ClientId: "webapp", RedirectUri: testRedirect, Scope: "openid", CodeChallenge: pkce.Challenge(fedVerifier), CodeChallengeMethod: "S256"}
	with := func(change func(*fedResumeParams)) fedResumeParams { p := good; change(&p); return p }
	for _, c := range []struct {
		what, org, name string
		p               fedResumeParams
		want            error
	}{
		{"a person of another organization", "elsewhere", "kim", good, errNotPermitted},
		{"one of a reserved organization", "admin", "root", good, errNotPermitted},
		{"a site not open to them", "hanzo", "alice", with(func(p *fedResumeParams) { p.RedirectUri = botRedirect }), errBetaDenied},
		{"no challenge", "hanzo", "alice", with(func(p *fedResumeParams) { p.CodeChallenge, p.CodeChallengeMethod = "", "" }), errPKCERequired},
	} {
		u, err := store.GetUserByName(tctx(), db, c.org, c.name)
		if err != nil || u == nil {
			t.Fatal(u, err)
		}
		if _, err := mayMint(tctx(), db, a, u.Owner+"/"+u.Name, Mint{RedirectUri: c.p.RedirectUri, CodeChallenge: c.p.CodeChallenge, CodeChallengeMethod: c.p.CodeChallengeMethod}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.what, err, c.want)
		}
	}
	if _, err := mayMint(tctx(), db, a, "hanzo/alice", Mint{RedirectUri: "https://elsewhere.example/cb", CodeChallenge: good.CodeChallenge, CodeChallengeMethod: "S256"}); err == nil {
		t.Error("an address that is not registered")
	}
	if _, err := mayMint(tctx(), db, a, "hanzo/alice", Mint{RedirectUri: testRedirect, CodeChallenge: good.CodeChallenge, CodeChallengeMethod: "S256"}); err != nil {
		t.Errorf("the control: %v", err)
	}
	if n, err := orm.TypedQuery[schema.Token](db).Count(tctx()); err != nil || n != 0 {
		t.Errorf("%d codes were written %v", n, err)
	}
}
