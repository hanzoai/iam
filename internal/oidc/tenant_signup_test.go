// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/url"
	"testing"

	"hanzo.ai/iam/pkg/store"
)

// An organization that uses IAM for its own application keeps its own people. They
// sign up into THAT org, never into `hanzo`; the application signs their tokens
// with the org's own cert under the org's own issuer; and nothing the platform
// trusts accepts such a token.
func TestTenant_ASignupAtTheOrgsOwnApplicationFilesThePersonInTheOrg(t *testing.T) {
	tn := newTenant(t)
	ctx := context.Background()
	seedOrg(t, tn.db, "hanzo")
	tn.appRow.EnableSignUp = true
	if err := tn.appRow.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}

	const pw = "correct horse battery staple"
	sent := &fakeSender{}
	bindSender(t, sent)
	seedMLDSACert(t, tn.db, "cert-platform") // a code is digested under the platform's own key
	// The org's own application sends the code that proves its person's address.
	if st, env := sendCode(t, tn.app, map[string]string{
		"dest": "bob@acme.example", "type": "email", "applicationId": "acme/portal",
	}); st != 200 || env["status"] != "ok" {
		t.Fatalf("send a code: %d %v", st, env)
	}
	status, env := signupRaw(t, tn.app, map[string]string{
		"application": "portal", "clientId": tenantClient, "organization": "acme",
		"username": "bob", "email": "bob@acme.example", "password": pw, "code": sent.newest(t),
	})
	if status != 200 || env["status"] != "ok" {
		t.Fatalf("signup refused: %d %v", status, env)
	}
	if u, _ := store.GetUserByName(ctx, tn.db, "acme", "bob"); u == nil {
		t.Fatal("the person is not in the org whose application they signed up at")
	}
	if u, _ := store.GetUserByName(ctx, tn.db, "hanzo", "bob"); u != nil {
		t.Fatal("the person was filed in hanzo")
	}

	// The org's application cannot register anybody into another org, hanzo above all.
	_, env = signupRaw(t, tn.app, map[string]string{
		"application": "portal", "clientId": tenantClient, "organization": "hanzo",
		"username": "mallory", "email": "mallory@example.com", "password": pw, "code": "123456",
	})
	if env["status"] == "ok" {
		t.Fatalf("an org's application registered a person into hanzo: %v", env)
	}
	if u, _ := store.GetUserByName(ctx, tn.db, "hanzo", "mallory"); u != nil {
		t.Fatal("mallory is in hanzo")
	}

	// bob signs in at the org's application and holds the org's token.
	code, resp, body := loginForCode(t, tn.app, map[string]string{
		"organization": "acme", "username": "bob", "password": pw,
		"clientId": tenantClient, "redirectUri": testRedirect, "scope": "openid profile email", "nonce": "n2",
	})
	if code == "" {
		t.Fatalf("no code for the person the org signed up: %d %s", resp.StatusCode, body)
	}
	tr, tok := exchangeCode(t, tn.app, url.Values{
		"code": {code}, "client_id": {tenantClient}, "client_secret": {"s3cret"}, "redirect_uri": {testRedirect},
	})
	if tr.StatusCode != 200 {
		t.Fatalf("exchange: %d %v", tr.StatusCode, tok)
	}
	access := tok["access_token"].(string)
	c, h := claimsOf(t, access)
	if c["iss"] != "https://hanzo.ai/acme" || c["owner"] != "acme" || h["kid"] != "acme-signing" {
		t.Fatalf("iss=%v owner=%v kid=%v, want the org's own", c["iss"], c["owner"], h["kid"])
	}
	if err := tn.verifyAt(t, "/acme"+PathJWKSRoot, access, "https://hanzo.ai/acme"); err != nil {
		t.Fatalf("the org's token does not verify at the org's key set: %v", err)
	}
	if err := second(verifyBearer(ctx, tn.db, access)); err == nil {
		t.Fatal("the platform accepted the org's token")
	}
	if err := second(VerifyToken(ctx, tn.db, access)); err == nil {
		t.Fatal("the platform's verifier accepted the org's token")
	}
}
