// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package mfa_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/mfa"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/store"
)

// An enrollment stands on the password that asked for it: once the account ends
// its sign-ins, the challenge adds no factor.
func TestEnroll_AddsNoFactorAfterTheAccountEndsItsSignIns(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)
	seedOrgApp(t, h.db, "admin", "admin-app")
	seedPasswordUser(t, h.db, "admin", "z", "StrongPass!2026", true)
	req := httptest.NewRequest("POST", oidc.PathLogin, strings.NewReader(
		`{"organization":"admin","username":"z","password":"StrongPass!2026","type":"code","clientId":"admin-app","redirectUri":"https://app.hanzo.ai/cb"}`))
	req.Host = "hanzo.id"
	req.Header.Set("Content-Type", "application/json")
	resp, err := testhttp.Do(h.app, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var login struct {
		Data2 struct {
			Challenge string `json:"challenge"`
		} `json:"data2"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&login); err != nil || login.Data2.Challenge == "" {
		t.Fatalf("no enrollment challenge: %v", err)
	}
	enroll := login.Data2.Challenge
	_, started := h.do(t, "POST", mfa.PathInitiate, enroll, `{"mfaType":"app"}`)
	secret := dataString(started, "secret")
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil || secret == "" {
		t.Fatalf("initiate: %v %v", started, err)
	}
	ctx := context.Background()
	if err := h.db.RunInTransaction(ctx, func(tx orm.DB) error {
		return store.Void(ctx, tx, "admin", "z", "", store.Act{Org: "admin"})
	}); err != nil {
		t.Fatal(err)
	}
	status, body := h.do(t, "POST", mfa.PathEnable, enroll, `{"mfaType":"app","secret":"`+secret+`","passcode":"`+code+`"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("enable: %d %v", status, body)
	}
	u, err := store.GetUserByName(ctx, h.db, "admin", "z")
	if err != nil || u == nil || factor.Has(u, factor.App) {
		t.Errorf("a factor was added: %v", err)
	}
}
