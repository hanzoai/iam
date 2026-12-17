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
