// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package authz_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	policy "hanzo.ai/authz"
	"hanzo.ai/iam/internal/testhttp"
)

func (h *harness) doWithHeaders(t *testing.T, method, path, bearer string, hdrs map[string]string, body any) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	req.Host = "hanzo.id"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := testhttp.Do(h.app, req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Verifies canonical IAM hierarchy rules across headers, claims, orgs, and disabled accounts:
// - Forged owner/admin headers and owner="admin" token claims never grant SuperAdmin.
// - Hanzo staff (including hanzo org admins) hold zero implicit SuperAdmin privileges.
// - Disabled SuperAdmin accounts are denied global administrative writes.
// - Cross-org admins are strictly tenant-isolated.
func TestCanonicalHierarchy_DeniesForgedHeadersClaimsStaffAndDisabledSuper(t *testing.T) {
	h := newHarness(t)

	hanzoBossTok := h.token(t, "hanzo/boss")
	hanzoForgedClaimTok := h.sharedAppToken(t, "hanzo/boss", policy.AdminOrg)
	orgbBobTok := h.token(t, "orgb/bob")
	orgbForgedClaimTok := h.sharedAppToken(t, "orgb/bob", policy.AdminOrg)

	forgedHeaders := map[string]string{
		"X-User-Owner":   "admin",
		"X-User-IsAdmin": "true",
		"X-Org-Id":       "admin",
		"X-Admin":        "true",
	}

	adminWriteBody := cert("admin", "forged-cert")

	// 1. Hanzo staff / org-admin denied SuperAdmin even with forged headers or owner="admin" JWT claim.
	for name, tok := range map[string]string{
		"hanzo boss":                    hanzoBossTok,
		"hanzo boss owner=admin claim":  hanzoForgedClaimTok,
		"orgb admin":                    orgbBobTok,
		"orgb admin owner=admin claim":  orgbForgedClaimTok,
	} {
		t.Run(name+"/superadmin write", func(t *testing.T) {
			if got := h.doWithHeaders(t, "POST", "/v1/iam/certs", tok, forgedHeaders, adminWriteBody); got != http.StatusForbidden {
				t.Fatalf("%s reached SuperAdmin cert write: status=%d, want 403", name, got)
			}
			if h.certExists(t, "admin", "forged-cert") {
				t.Fatal("SuperAdmin cert persisted for non-SuperAdmin")
			}
		})
	}

	// 2. Hanzo org admin denied cross-org writes into orgb.
	if got := h.doWithHeaders(t, "POST", "/v1/iam/users", hanzoBossTok, map[string]string{"X-Org-Id": "orgb"}, user("orgb", "intruder")); got != http.StatusForbidden {
		t.Fatalf("hanzo/boss wrote cross-org user in orgb: status=%d, want 403", got)
	}
	if h.userExists(t, "orgb", "intruder") {
		t.Fatal("cross-org user persisted")
	}

	// 3. Orgb org admin denied cross-org writes into hanzo.
	if got := h.doWithHeaders(t, "POST", "/v1/iam/users", orgbBobTok, map[string]string{"X-Org-Id": "hanzo"}, user("hanzo", "intruder")); got != http.StatusForbidden {
		t.Fatalf("orgb/bob wrote cross-org user in hanzo: status=%d, want 403", got)
	}
	if h.userExists(t, "hanzo", "intruder") {
		t.Fatal("cross-org user persisted in hanzo")
	}

	// 4. Disabled SuperAdmin denied SuperAdmin writes (fails authN with 401 or authZ with 403).
	seedUser(t, h.db, policy.AdminOrg, "disabled-super", true, false, true)
	disabledTok := h.token(t, "admin/disabled-super")
	if got := h.doWithHeaders(t, "POST", "/v1/iam/certs", disabledTok, nil, cert("admin", "disabled-cert")); got != http.StatusUnauthorized && got != http.StatusForbidden {
		t.Fatalf("disabled SuperAdmin wrote cert: status=%d, want 401 or 403", got)
	}
	if h.certExists(t, "admin", "disabled-cert") {
		t.Fatal("disabled SuperAdmin persisted cert")
	}
}
