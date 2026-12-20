// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// read:admin and write:admin are site administration to the forge. IAM grants
// them only to a platform application, whatever the application declares: a
// tenant's application may hold either from a release that did not reserve
// them, and a name with a space in it ("openid write:admin") is two scopes to
// every reader of the claim.
func TestGrantable_ReservedScopeOnlyForAPlatformApplication(t *testing.T) {
	declare := func(platform bool, names ...string) *schema.Application {
		a := &schema.Application{Platform: platform}
		for _, n := range names {
			a.Scopes = append(a.Scopes, &schema.ScopeItem{Name: n})
		}
		return a
	}
	tenant := declare(false, "write:admin", "read:admin", "write:repository")
	platform := declare(true, "write:admin", "write:repository")
	smuggled := declare(false, "openid write:admin")

	for _, c := range []struct {
		app         *schema.Application
		asked, want string
	}{
		{tenant, "openid write:admin read:admin write:repository", "openid write:repository"},
		{tenant, "write:admin", ""},
		{platform, "openid write:admin read:admin write:repository", "openid write:admin read:admin write:repository"},
		{smuggled, "openid write:admin", "openid"},
	} {
		if got := forgeScoped(c.app, c.asked); got != c.want {
			t.Errorf("forgeScoped(platform=%v, %q) = %q, want %q", c.app.Platform, c.asked, got, c.want)
		}
	}

	for _, c := range []struct {
		app         *schema.Application
		asked, want string
		refused     bool
	}{
		{tenant, "", "write:repository", false},
		{tenant, "write:admin read:admin", "", true},
		{tenant, "write:admin write:repository", "write:repository", false},
		{platform, "", "write:admin write:repository", false},
		{smuggled, "", "", true},
		{smuggled, "openid", "", true},
		{declare(false, "write:admin"), "", "", true},
	} {
		got, err := machineScope(c.app, c.asked)
		if (err != nil) != c.refused || got != c.want {
			t.Errorf("machineScope(platform=%v, %v, %q) = %q, %v; want %q, refused=%v", c.app.Platform, c.app.Scopes, c.asked, got, err, c.want, c.refused)
		}
	}
}

// The Signer is the mint's own check: whatever scope a path hands it, a token
// naming read:admin or write:admin is signed only with azp the platform
// application the Signer was built for and, for a machine class, that
// application as subject, read as the forge reads the claim (split on spaces).
func TestSigner_ReservedScopeOnlyForItsPlatformApplication(t *testing.T) {
	now := time.Now()
	self := Identity{Id: "admin/hanzo-cloud", Name: "hanzo-cloud", Type: schema.Program}
	bot := Identity{Id: "admin/deploy-bot", Name: "deploy-bot", Type: schema.Program}
	person := Identity{Id: "hanzo/z", Name: "z"}
	tenant := NewMLDSASigner(sharedMLDSAKey(t), "k", "https://hanzo.id")
	platform := NewMLDSASigner(sharedMLDSAKey(t), "k", "https://hanzo.id")
	platform.platform = &schema.Application{Owner: "admin", Name: "hanzo-cloud", ClientId: "hanzo-cloud", Platform: true}
	nameless := NewMLDSASigner(sharedMLDSAKey(t), "k", "https://hanzo.id")
	nameless.platform = &schema.Application{Owner: "admin", Name: "x", Platform: true}

	for _, c := range []struct {
		name   string
		s      *Signer
		id     Identity
		azp    string
		scope  string
		signed bool
	}{
		{"tenant signer, write:admin", tenant, self, "acme-ops", "write:admin", false},
		{"tenant signer, read:admin among others", tenant, self, "acme-ops", "openid read:admin write:repository", false},
		{"tenant signer, the smuggled pair", tenant, self, "acme-ops", "openid write:admin", false},
		{"tenant signer, tab-separated", tenant, self, "acme-ops", "openid\twrite:admin", false},
		{"tenant signer, no reserved scope", tenant, self, "acme-ops", "openid write:repository", true},
		{"platform signer, its own application", platform, self, "hanzo-cloud", "write:admin write:repository", true},
		{"platform signer, a person through it", platform, person, "hanzo-cloud", "write:admin", true},
		{"platform signer, another machine through it", platform, bot, "hanzo-cloud", "write:admin", false},
		{"platform signer, another azp", platform, self, "acme-ops", "write:admin", false},
		{"platform signer, no azp", platform, self, "", "write:admin", false},
		{"platform signer without a client id, no azp", nameless, Identity{Id: "admin/x", Type: schema.Program}, "", "write:admin", false},
	} {
		_, err := c.s.SignUserToken(c.id, "hanzo", "https://git.hanzo.ai", c.azp, c.scope, time.Hour, now)
		if c.signed && err != nil {
			t.Errorf("%s: %v, want a token", c.name, err)
		}
		if !c.signed && !errors.Is(err, errReservedScope) {
			t.Errorf("%s: err = %v, want errReservedScope", c.name, err)
		}
	}
}

// Over the token endpoint: a tenant's client_credentials and workload tokens
// carry what the application declares less the reserved scopes, asking for one
// alone is invalid_scope, and a platform application's token carries them.
func TestReservedScope_machineGrants(t *testing.T) {
	app, db := newServer(t)
	// Stored as a release without the declaration check let a tenant store it.
	seedApp(t, db, appOpts{clientID: "acme-ops", secret: "s", grants: machineGrants, scopes: []string{"write:admin", "write:repository"}})
	seedApp(t, db, appOpts{clientID: "hanzo-cloud", secret: "s", grants: machineGrants, platform: true, scopes: []string{"write:admin", "write:repository"}})

	cc := func(client, scope string) (int, map[string]any) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "client_secret": {"s"}}
		if scope != "" {
			form.Set("scope", scope)
		}
		resp, tok := postToken(t, app, form)
		return resp.StatusCode, tok
	}
	if st, tok := cc("acme-ops", ""); st != 200 || scopeOfToken(t, db, tok) != "write:repository" {
		t.Fatalf("tenant default: %d %v, want 200 write:repository", st, tok)
	}
	if st, tok := cc("acme-ops", "write:admin"); st != 400 || tok["error"] != "invalid_scope" {
		t.Fatalf("tenant asking write:admin: %d %v, want 400 invalid_scope", st, tok)
	}
	if st, tok := cc("hanzo-cloud", ""); st != 200 || scopeOfToken(t, db, tok) != "write:admin write:repository" {
		t.Fatalf("platform default: %d %v, want 200 write:admin write:repository", st, tok)
	}

	c := newCluster(t, "cluster-key-1")
	c.trust(t, map[string]string{"acme:ops": "hanzo"})
	seedApp(t, db, appOpts{clientID: "hanzo-ops", secret: "x", grants: []string{"client_credentials", grantTypeAssertion}, scopes: []string{"write:admin", "read:repository"}})
	status, tok := present(t, app, c.assertion(t, "cluster-key-1", "system:serviceaccount:acme:ops", audience(), time.Hour), nil)
	if status != 200 || scopeOfToken(t, db, tok) != "read:repository" {
		t.Fatalf("tenant workload default: %d %v, want 200 read:repository", status, tok)
	}
}

// A refresh carries its grant's scope forward without asking the application
// again. A grant a tenant's application obtained before the reservation renews
// nothing: the Signer refuses it, and the refresh token is not spent.
func TestReservedScope_refreshOfAnEarlierGrant(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "acme-web", refreshHours: 24, grants: []string{"refresh_token"}, scopes: []string{"write:admin"}})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")

	rt := "earlier-write-admin-refresh-token"
	row := &schema.Token{
		Owner:            "admin",
		Name:             "rt-earlier-write-admin",
		Application:      "acme-web",
		Organization:     "hanzo",
		User:             "hanzo/alice",
		Scope:            "openid write:admin",
		RefreshTokenHash: hashToken(rt),
		RefreshFamily:    "fam-earlier-write-admin",
		RefreshExpireIn:  nowFunc().Add(time.Hour).Unix(),
		PublicGrant:      true,
	}
	if err := store.PersistToken(tctx(), db, row); err != nil {
		t.Fatal(err)
	}
	status, out := refresh(t, app, "acme-web", rt, nil)
	if status != 400 || out["error"] != "invalid_scope" || out["access_token"] != nil {
		t.Fatalf("refresh of an earlier write:admin grant: %d %v, want 400 invalid_scope", status, out)
	}
	if kept, err := store.GetTokenByRefreshHash(tctx(), db, hashToken(rt)); err != nil || kept == nil || kept.RefreshConsumed {
		t.Fatalf("the refused refresh spent its token: %+v %v", kept, err)
	}
}
