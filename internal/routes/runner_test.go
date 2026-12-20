// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package routes_test

// A runner credential's token is the Factory's. Its audience names the Factory, but IAM's
// bearer check does not compare audiences, so what keeps it from acting at an IAM route
// is the hanzo_runner marker. Driven over the mounted router with the REAL mint and the
// REAL exchange, then at the admin routes an organization's administrator reaches.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const jwtBearerGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"

func TestRunnerToken_ActsAtNoIAMRoute(t *testing.T) {
	h := newHarness(t)
	t.Setenv("IAM_RUNNER_CLIENT", "hanzo-git")
	forge := orm.New[schema.Application](h.db)
	forge.Owner, forge.Name, forge.ClientId = "admin", "hanzo-git", "hanzo-git"
	forge.Organization, forge.Cert, forge.ExpireInHours = "hanzo", signingKid, 1
	forge.GrantTypes = []string{jwtBearerGrant}
	forge.SetId("admin/hanzo-git")
	if err := forge.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed the Factory's application: %v", err)
	}

	// orgb/bob, an administrator and the owner of orgb, mints the credential at the mounted route.
	if _, err := store.EnsureMembership(context.Background(), h.db, "orgb/bob", "orgb", store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	status, body := h.write(t, h.token(t, "orgb/bob"), "POST", "/v1/iam/service-accounts/runner", `{"organization":"orgb"}`, "")
	var minted struct {
		Credential, Subject string
	}
	if json.Unmarshal([]byte(body), &minted) != nil || status != 200 || minted.Credential == "" || uuid.Validate(minted.Subject) != nil {
		t.Fatalf("mint: %d %.200s", status, body)
	}

	// The broker's exchange.
	form := url.Values{"grant_type": {jwtBearerGrant}, "assertion": {minted.Credential}, "resource": {"hanzo-git"}, "scope": {"runner"}}
	req := httptest.NewRequest("POST", "/v1/iam/oauth/token", strings.NewReader(form.Encode()))
	req.Host = "hanzo.id"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, body = h.do(t, req)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &tok) != nil || status != 200 || tok.AccessToken == "" {
		t.Fatalf("exchange: %d %.200s", status, body)
	}
	runner := tok.AccessToken

	// Every route an administrator of orgb reaches refuses it: the Guard answers 401
	// before any handler reads who it is, and the mint answers 401 to it too.
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/iam/users?owner=orgb", ""},
		{"POST", "/v1/iam/service-accounts", `{"organization":"orgb","name":"mole"}`},
		{"POST", "/v1/iam/service-accounts/orgb-runner/keys", `{"organization":"orgb"}`},
		{"DELETE", "/v1/iam/service-accounts/orgb-runner", `{"organization":"orgb"}`},
		{"POST", "/v1/iam/memberships", `{"user":"orgb/bob","org":"orgb","role":"admin"}`},
		{"POST", "/v1/iam/service-accounts/runner", `{"organization":"orgb"}`},
	} {
		if status, body := h.write(t, runner, c.method, c.path, c.body, ""); status != 401 {
			t.Errorf("the runner's token at %s %s: %d %.120s, want 401", c.method, c.path, status, body)
		}
	}
	if u := h.stored(t, "orgb", "orgb-mole"); u != nil {
		t.Errorf("the runner's token made %s", u.Name)
	}

	// The marker is what refuses it: the same administrator's token without it is
	// admitted, and with it is not, whatever the subject holds.
	claims := func(marked bool) jwt.MapClaims {
		c := jwt.MapClaims{"sub": "orgb/bob", "tokenType": "access-token", "iss": "https://hanzo.id", "aud": "hanzo-git", "scope": "runner"}
		if marked {
			c["hanzo_runner"] = map[string]string{"for": "orgb", "kind": "org", "id": "reg_x"}
		}
		return c
	}
	if status, body := h.get(t, "/v1/iam/users?owner=orgb", h.signed(t, claims(false))); status != 200 {
		t.Errorf("control: the administrator's token without the marker: %d %.120s", status, body)
	}
	if status, body := h.get(t, "/v1/iam/users?owner=orgb", h.signed(t, claims(true))); status != 401 {
		t.Errorf("the administrator's token with the marker: %d %.120s, want 401", status, body)
	}
	// And the account's own ordinary token is a member's: refused at an admin route.
	if status, body := h.write(t, h.token(t, "orgb/orgb-runner"), "POST", "/v1/iam/service-accounts", `{"organization":"orgb","name":"mole"}`, ""); status == 200 && !strings.Contains(body, `"status":"error"`) {
		t.Errorf("the runner account's own token created an account: %d %.120s", status, body)
	}
}
