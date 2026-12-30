package oidc

import (
	"net/url"
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/orm"
)

// A forge scope asked for is granted only when the application holds it. OIDC
// scopes ride beside them untouched.

func scopeOfToken(t *testing.T, db orm.DB, tok map[string]any) string {
	t.Helper()
	access, _ := tok["access_token"].(string)
	if access == "" {
		t.Fatalf("no access_token; body=%v", tok)
	}
	claims, err := verifyToken(tctx(), db, access)
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	return claims.Scope
}

func TestForgeScoped(t *testing.T) {
	app := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "write:repository"}, {Name: "read:package"}}}
	for _, c := range []struct{ asked, want string }{
		{"", ""},
		{"openid profile", "openid profile"},
		{"write:repository", "write:repository"},
		{"read:repository", "read:repository"}, // narrower than a held write
		{"write:package", ""},                  // read held, write not
		{"read:package", "read:package"},
		{"all", ""},
		{"write:admin write:organization", ""},
		{"openid all write:repository write:repository", "openid write:repository"},
		{"public-only write:repository", "write:repository"}, // public-only must be held too
		{"read:bogus write:", "read:bogus write:"},           // not forge vocabulary: not ours to trim
	} {
		if got := forgeScoped(app, c.asked); got != c.want {
			t.Errorf("forgeScoped(%q) = %q, want %q", c.asked, got, c.want)
		}
	}
	if got := forgeScoped(&schema.Application{}, "openid all write:repository"); got != "openid" {
		t.Errorf("an application holding nothing was granted %q", got)
	}
	held := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "all"}, {Name: "public-only"}}}
	if got := forgeScoped(held, "all public-only"); got != "all public-only" {
		t.Errorf("held scopes were trimmed: %q", got)
	}
}

func TestForgeScope_clientCredentials(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "svc", secret: "s", grants: machineGrants, scopes: []string{"read:repository"}})
	_, tok := postToken(t, app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"s"},
		"scope": {"read:repository write:repository all write:admin"},
	})
	if got := scopeOfToken(t, db, tok); got != "read:repository" {
		t.Errorf("scope = %q, want only read:repository", got)
	}
}

func TestForgeScope_clientCredentialsDefaultIsUnchanged(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "svc", secret: "s", grants: machineGrants})
	_, tok := postToken(t, app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"s"},
	})
	if got := scopeOfToken(t, db, tok); got != "" {
		t.Errorf("scope = %q, want none", got)
	}
}

func TestForgeScope_workload(t *testing.T) {
	c := newCluster(t, "cluster-key-1")
	c.trust(t, map[string]string{"hanzo:pkg": "hanzo"})
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-pkg", secret: "x", grants: []string{"client_credentials", grantTypeAssertion},
		scopes: []string{"read:repository", "read:package"}})
	status, tok := present(t, app,
		c.assertion(t, "cluster-key-1", "system:serviceaccount:hanzo:pkg", audience(), time.Hour),
		url.Values{"scope": {"read:repository write:repository read:package all"}})
	if status != 200 {
		t.Fatalf("status = %d; body=%v", status, tok)
	}
	if got := scopeOfToken(t, db, tok); got != "read:repository read:package" {
		t.Errorf("scope = %q, want read:repository read:package", got)
	}
}

func TestForgeScope_passwordAndRefresh(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "web", secret: "s", refreshHours: 24,
		grants: []string{"password", "refresh_token"}, scopes: []string{"write:repository"}})
	seedUser(t, db, "alice", "alice@hanzo.ai", "correct horse")
	_, tok := postToken(t, app, url.Values{
		"grant_type": {"password"}, "client_id": {"web"}, "client_secret": {"s"},
		"organization": {"hanzo"}, "username": {"alice@hanzo.ai"}, "password": {"correct horse"},
		"scope": {"openid write:repository write:issue all"},
	})
	if got := scopeOfToken(t, db, tok); got != "openid write:repository" {
		t.Fatalf("scope = %q, want openid write:repository", got)
	}
	// A refresh may narrow and never widen what the grant holds.
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token; body=%v", tok)
	}
	resp, wide := postToken(t, app, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"web"}, "client_secret": {"s"},
		"refresh_token": {rt}, "scope": {"write:repository all"},
	})
	if resp.StatusCode != 400 {
		t.Errorf("a refresh asking beyond the grant answered %d (%v), want 400", resp.StatusCode, wide)
	}
}

func TestForgeScope_tokenExchange(t *testing.T) {
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "hanzo-console")
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret", scopes: []string{"read:repository"}})
	seedUser(t, db, "alice", "alice@hanzo.ai", "correct horse")
	subject := subjectTokenFor(t, app, "hanzo-console", "top-secret", "hanzo", "alice@hanzo.ai", "correct horse")
	status, tok := exchange(t, app, "hanzo-console", "top-secret", url.Values{
		"subject_token": {subject}, "subject_token_type": {subjectTokenTypeAccess},
		"resource": {"hanzo-cloud"}, "scope": {"read:repository write:repository all"},
	})
	if status != 200 {
		t.Fatalf("status = %d; body=%v", status, tok)
	}
	if got := scopeOfToken(t, db, tok); got != "read:repository" {
		t.Errorf("scope = %q, want read:repository", got)
	}
}

func TestForgeScope_code(t *testing.T) {
	app := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "read:repository"}}}
	row, err := MintCode(app, "hanzo/alice", "openid read:repository write:repository all", "", "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if row.Scope != "openid read:repository" {
		t.Errorf("code scope = %q, want openid read:repository", row.Scope)
	}
}

func TestMachineScope_DefaultsToDeclaredScopesWhenOmittedAndRefusesEscape(t *testing.T) {
	c := newCluster(t, "cluster-key-1")
	c.trust(t, map[string]string{"hanzo-build:scoped-app": "hanzo"})
	app, db := newServer(t)
	seedApp(t, db, appOpts{
		clientID: "hanzo-scoped-app",
		secret:   "s",
		grants:   []string{"client_credentials", grantTypeAssertion},
		scopes:   []string{"read:repository", "read:package"},
	})

	// 1. Workload jwt-bearer with NO scope parameter defaults to declared scopes
	//    (caller cannot escape restriction by omitting scope).
	status, tok := present(t, app,
		c.assertion(t, "cluster-key-1", "system:serviceaccount:hanzo-build:scoped-app", audience(), time.Hour),
		nil)
	if status != 200 {
		t.Fatalf("workload default scope status = %d; body=%v", status, tok)
	}
	if got := scopeOfToken(t, db, tok); got != "read:repository read:package" {
		t.Errorf("workload default scope = %q, want %q", got, "read:repository read:package")
	}

	// 2. Workload jwt-bearer narrowing to a subset succeeds.
	status, tok = present(t, app,
		c.assertion(t, "cluster-key-1", "system:serviceaccount:hanzo-build:scoped-app", audience(), time.Hour),
		url.Values{"scope": {"read:repository"}})
	if status != 200 {
		t.Fatalf("workload narrowed scope status = %d; body=%v", status, tok)
	}
	if got := scopeOfToken(t, db, tok); got != "read:repository" {
		t.Errorf("workload narrowed scope = %q, want %q", got, "read:repository")
	}

	// 3. Workload jwt-bearer asking only for unheld scopes (e.g. openid) fails closed.
	status, body := present(t, app,
		c.assertion(t, "cluster-key-1", "system:serviceaccount:hanzo-build:scoped-app", audience(), time.Hour),
		url.Values{"scope": {"openid profile"}})
	if status != 400 || body["error"] != "invalid_scope" {
		t.Fatalf("workload unheld scope = %d %v, want 400 invalid_scope", status, body)
	}

	// 4. client_credentials with NO scope parameter also defaults to declared scopes.
	resp, ccTok := postToken(t, app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"hanzo-scoped-app"}, "client_secret": {"s"},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("client_credentials default scope status = %d; body=%v", resp.StatusCode, ccTok)
	}
	if got := scopeOfToken(t, db, ccTok); got != "read:repository read:package" {
		t.Errorf("client_credentials default scope = %q, want %q", got, "read:repository read:package")
	}

	// 5. client_credentials asking only for unheld scopes fails closed.
	resp, ccErr := postToken(t, app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"hanzo-scoped-app"}, "client_secret": {"s"},
		"scope": {"openid"},
	})
	if resp.StatusCode != 400 || ccErr["error"] != "invalid_scope" {
		t.Fatalf("client_credentials unheld scope = %d %v, want 400 invalid_scope", resp.StatusCode, ccErr)
	}
}

func TestReleaseScopesRequireAnExplicitDeclaration(t *testing.T) {
	for _, scope := range []string{"oci:pull", "oci:pull:hanzo-inc/cloud", "git_factory_release_source", "platform_factory_release_submit", "platform_factory_release_status", checksClaimScope, checksReportScope, "factory:publish"} {
		for _, a := range []*schema.Application{{}, {Scopes: []*schema.ScopeItem{nil, {Name: " "}}}, {Scopes: []*schema.ScopeItem{{Name: "all"}}}} {
			if got, err := machineScope(a, scope); err == nil || got != "" {
				t.Errorf("undeclared %s accepted", scope)
			}
			if got := forgeScoped(a, "openid "+scope); got != "openid" {
				t.Errorf("unexpected scope %q", got)
			}
		}
		a := &schema.Application{Scopes: []*schema.ScopeItem{{Name: scope}}}
		if got, err := machineScope(a, scope); err != nil || got != scope {
			t.Errorf("declared %s refused", scope)
		}
	}
	if got, err := machineScope(&schema.Application{}, "unrelated"); err != nil || got != "unrelated" {
		t.Fatal("changed legacy behavior")
	}
}

func TestReleaseScopeUnconfiguredMachineRefused(t *testing.T) {
	c := newCluster(t, "cluster-key-1")
	c.trust(t, map[string]string{"hanzo:pkg": "hanzo"})
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-pkg", secret: "x", grants: []string{"client_credentials", grantTypeAssertion}})
	resp, tok := postToken(t, app, url.Values{"grant_type": {"client_credentials"}, "client_id": {"hanzo-pkg"}, "client_secret": {"x"}, "scope": {"openid platform_factory_release_submit"}})
	if resp.StatusCode != 400 || tok["error"] != "invalid_scope" || tok["access_token"] != nil {
		t.Errorf("unexpected client_credentials status %d", resp.StatusCode)
	}
	status, tok := present(t, app, c.assertion(t, "cluster-key-1", "system:serviceaccount:hanzo:pkg", audience(), time.Hour), url.Values{"scope": {"oci:pull:hanzo-inc/cloud"}})
	if status != 400 || tok["error"] != "invalid_scope" || tok["access_token"] != nil {
		t.Errorf("unexpected workload status %d", status)
	}
}
