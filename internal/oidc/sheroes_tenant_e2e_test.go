// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/http"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func seedSheroesTestApp(t *testing.T, db orm.DB, owner, clientID, org, orgChoice string, shared, signup, codeSignin bool) {
	t.Helper()
	seedMLDSACert(t, db, "cert-"+clientID)
	a := orm.New[schema.Application](db)
	a.Owner, a.Name, a.ClientId = owner, clientID, clientID
	a.Organization, a.OrgChoiceMode = org, orgChoice
	a.IsShared, a.EnableSignUp, a.EnableCodeSignin = shared, signup, codeSignin
	a.EnablePassword, a.TokenFormat = true, "JWT"
	a.Cert = "cert-" + clientID
	a.RedirectUris = []string{testRedirect}
	a.SetId(owner + "/" + clientID)
	if err := a.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed app %s/%s: %v", owner, clientID, err)
	}
}

func TestSheroes_EndToEnd_Identifier_OTP_Federation_And_Isolation(t *testing.T) {
	fresh(t)
	app, db := newServer(t)
	seedOrg(t, db, "hanzo")
	seedOrg(t, db, "sheroes")

	seedSheroesTestApp(t, db, "admin", "hanzo-app", "hanzo", "create", false, true, true)
	seedSheroesTestApp(t, db, "admin", "hanzo-console", "hanzo", "create", false, true, true)
	seedSheroesTestApp(t, db, "admin", "hanzo-cloud", "hanzo", "create", true, true, true)
	seedSheroesTestApp(t, db, "admin", "hanzo-platform", "hanzo", "", true, true, true)
	seedSheroesTestApp(t, db, "admin", "hanzo-build", "hanzo", "create", false, true, true)
	seedSheroesTestApp(t, db, "hanzo", "sheroes-app", "hanzo", "create", true, true, true)
	seedSheroesTestApp(t, db, "sheroes", "sheroes-tenant-app", "sheroes", "", false, true, true)
	seedSheroesTestApp(t, db, "hanzo", "closed-app", "hanzo", "", false, false, false)
	seedSheroesTestApp(t, db, "admin", "admin-app", "admin", "", false, true, true)

	// Seed sheroes/sairee without password (matching live onboarding state) + SignupApplication=hanzo-app.
	u := orm.New[schema.User](db)
	u.Id = "cb6400e9-96a0-47c3-b826-1627fd9099eb"
	u.Owner, u.Name = "sheroes", "sairee"
	u.Email = "sairee@young.partners"
	u.IsAdmin = true
	u.SignupApplication = "hanzo-app"
	u.SetId("sheroes/sairee")
	if err := u.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed sairee: %v", err)
	}
	if _, err := store.EnsureMembership(tctx(), db, "sheroes/sairee", "sheroes", store.RoleAdmin); err != nil {
		t.Fatalf("seed membership: %v", err)
	}

	// 1. /v1/iam/auth/identifier must find sairee@young.partners across all 7 allowed apps.
	for _, cid := range []string{"hanzo-app", "hanzo-console", "hanzo-cloud", "hanzo-platform", "hanzo-build", "sheroes-app", "sheroes-tenant-app"} {
		code, body := identify(t, app, "198.51.100.42", map[string]string{"clientId": cid, "identifier": "sairee@young.partners"})
		if code != http.StatusOK {
			t.Fatalf("%s identifier status=%d body=%v", cid, code, body)
		}
		data, _ := body["data"].(map[string]any)
		if data["account"] != true {
			t.Fatalf("%s identifier account=%v, want true (body=%v)", cid, data["account"], body)
		}
	}
	// Security control: closed and admin-org apps refuse lookup.
	for _, cid := range []string{"closed-app", "admin-app"} {
		if code, _ := identify(t, app, "198.51.100.43", map[string]string{"clientId": cid, "identifier": "sairee@young.partners"}); code != http.StatusBadRequest {
			t.Fatalf("%s identifier status=%d, want 400", cid, code)
		}
	}

	// 2. Email OTP send + code login must sign in sheroes/sairee without creating duplicates.
	sent := &fakeSender{}
	bindSender(t, sent)
	for _, tc := range []struct {
		appID    string
		clientID string
		org      string
	}{
		{"hanzo/sheroes-app", "sheroes-app", "hanzo"},
		{"sheroes/sheroes-tenant-app", "sheroes-tenant-app", "sheroes"},
		{"admin/hanzo-platform", "hanzo-platform", "hanzo"},
	} {
		status, env := sendCode(t, app, map[string]string{
			"dest": "sairee@young.partners", "type": "email", "applicationId": tc.appID,
		})
		if status != 200 || env["status"] != "ok" {
			t.Fatalf("%s sendCode: status=%d env=%v", tc.clientID, status, env)
		}
		otpCode := codeIn(t, sent.sent[len(sent.sent)-1].Body)
		v := "pkce-verifier-" + tc.clientID + "-123456789012345678901234567890"
		_, raw := do(t, app, jsonReq("POST", PathLogin, map[string]string{
			"organization":        tc.org,
			"username":            "sairee@young.partners",
			"code":                otpCode,
			"application":         tc.clientID,
			"clientId":            tc.clientID,
			"redirectUri":         testRedirect,
			"scope":               "openid profile email",
			"type":                "code",
			"codeChallenge":       pkce.Challenge(v),
			"codeChallengeMethod": "S256",
		}))
		m := decode(t, raw)
		if m["status"] != "ok" || m["data"] == "" {
			t.Fatalf("%s code login failed: %v", tc.clientID, m)
		}
	}

	// Verify zero duplicate users were created for sairee@young.partners.
	allUsers, err := orm.TypedQuery[schema.User](db).Filter("Email=", "sairee@young.partners").GetAll(tctx())
	if err != nil || len(allUsers) != 1 {
		t.Fatalf("expected exactly 1 user for sairee@young.partners, got %d (err=%v)", len(allUsers), err)
	}

	// 3. Google OAuth linkOrProvision resolves sheroes/sairee with no duplicates across sheroes-app, hanzo-cloud, hanzo-platform, and sheroes-tenant-app.
	prov := &schema.Provider{Type: "Google"}
	prov.Owner, prov.Name = "admin", "provider-google"
	for _, cid := range []string{"sheroes-app", "hanzo-cloud", "hanzo-platform", "sheroes-tenant-app"} {
		a, err := store.GetApplicationByClientId(tctx(), db, cid)
		if err != nil || a == nil {
			t.Fatalf("load app %s: %v", cid, err)
		}
		resolved, link, err := linkOrProvision(tctx(), db, a, prov, federatedIdentity{
			subject: "google-sub-sairee", email: "sairee@young.partners", emailVerified: true,
		})
		if err != nil || resolved == nil || resolved.Owner != "sheroes" || resolved.Name != "sairee" || link == nil {
			t.Fatalf("%s federation resolved=%+v link=%+v err=%v", cid, resolved, link, err)
		}
	}
}
