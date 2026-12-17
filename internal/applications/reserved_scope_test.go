// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package applications_test

import "testing"

// read:admin and write:admin make a token a resource server's site
// administrator, so only a SuperAdmin declares them on an application. A tenant
// admin is refused adding either, on create and on update; keeping one a
// SuperAdmin declared, or removing it, stays theirs.
func TestReservedScope_OnlyASuperAdminDeclaresOne(t *testing.T) {
	h := newOrgHarness(t)
	boss := h.token(t, "acme/boss")
	root := h.token(t, "admin/root")
	app := func(name, scopes string) string {
		return `{"owner":"acme","name":"` + name + `","organization":"acme","clientId":"` + name + `","scopes":[` + scopes + `]}`
	}

	for _, scope := range []string{"write:admin", "read:admin", " write:admin "} {
		if st := h.do(t, "POST", "/v1/iam/applications", boss, app("acme-svc", `{"name":"`+scope+`"}`)); st != 403 {
			t.Fatalf("a tenant admin declared %q on a new application: status=%d, want 403", scope, st)
		}
	}
	if st := h.do(t, "POST", "/v1/iam/applications", boss, app("acme-svc", `{"name":"write:repository"}`)); st != 200 {
		t.Fatalf("a tenant admin's ordinary scope: status=%d, want 200", st)
	}
	if st := h.do(t, "PUT", "/v1/iam/applications/acme/acme-svc", boss, app("acme-svc", `{"name":"write:repository"},{"name":"write:admin"}`)); st != 403 {
		t.Fatalf("a tenant admin added write:admin to an application: status=%d, want 403", st)
	}
	if got := h.stored(t, "acme/acme-svc").Scopes; len(got) != 1 || got[0].Name != "write:repository" {
		t.Fatalf("a refused update changed the scopes: %+v", got)
	}

	if st := h.do(t, "POST", "/v1/iam/applications", root, app("acme-ops", `{"name":"write:admin"}`)); st != 200 {
		t.Fatalf("a SuperAdmin declared write:admin: status=%d, want 200", st)
	}
	if st := h.do(t, "PUT", "/v1/iam/applications/acme/acme-ops", boss, app("acme-ops", `{"name":"write:admin"},{"name":"read:user"}`)); st != 200 {
		t.Fatalf("a tenant admin kept the SuperAdmin's write:admin while editing: status=%d, want 200", st)
	}
	if st := h.do(t, "PUT", "/v1/iam/applications/acme/acme-ops", boss, app("acme-ops", `{"name":"read:user"}`)); st != 200 {
		t.Fatalf("a tenant admin removed write:admin: status=%d, want 200", st)
	}
	if st := h.do(t, "PUT", "/v1/iam/applications/acme/acme-ops", boss, app("acme-ops", `{"name":"read:user"},{"name":"read:admin"}`)); st != 403 {
		t.Fatalf("a tenant admin declared read:admin once the SuperAdmin's scope was gone: status=%d, want 403", st)
	}
}

// A scope name is one RFC 6749 §3.3 scope-token. A name holding a space is two
// scopes to every reader of a token's `scope` claim, so "openid write:admin"
// declared as one name would carry write:admin past the reservation above. The
// rule is the row's, so a SuperAdmin meets it too, on create and on update.
func TestScopeName_IsOneScopeToken(t *testing.T) {
	h := newOrgHarness(t)
	boss := h.token(t, "acme/boss")
	root := h.token(t, "admin/root")
	app := func(name, scopes string) string {
		return `{"owner":"acme","name":"` + name + `","organization":"acme","clientId":"` + name + `","scopes":[` + scopes + `]}`
	}

	for _, bad := range []string{`openid write:admin`, `openid\twrite:admin`, `read:user\nwrite:admin`, ` read:user`, `read:user `, `caf\u00e9`, `a\"b`, `a\\b`} {
		for _, who := range []string{boss, root} {
			if st := h.do(t, "POST", "/v1/iam/applications", who, app("acme-svc", `{"name":"`+bad+`"}`)); st != 400 {
				t.Fatalf("scope name %q on a new application: status=%d, want 400", bad, st)
			}
		}
	}
	if st := h.do(t, "POST", "/v1/iam/applications", boss, app("acme-svc", `{"name":"openid"},{"name":""},{"name":"https://api.example.com/read"}`)); st != 200 {
		t.Fatalf("scope-tokens and an empty item: status=%d, want 200", st)
	}
	if st := h.do(t, "PUT", "/v1/iam/applications/acme/acme-svc", boss, app("acme-svc", `{"name":"openid"},{"name":"profile write:admin"}`)); st != 400 {
		t.Fatalf("an update declaring \"profile write:admin\": status=%d, want 400", st)
	}
	for _, s := range h.stored(t, "acme/acme-svc").Scopes {
		if s.Name == "profile write:admin" {
			t.Fatalf("a refused update stored its scopes: %+v", h.stored(t, "acme/acme-svc").Scopes)
		}
	}
}
