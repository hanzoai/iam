// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/url"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// A platform application that may exchange tokens and declares write:admin
// does not lend it to a service account: an `application`-typed token naming
// write:admin is signed only with the platform application as subject
// (Signer.reserves), so the exchange is refused invalid_scope.
func TestRedR6_ExchangeLendsAPlatformAppsReservedScopeToAServiceAccount(t *testing.T) {
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "hanzo-console")
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret", platform: true,
		scopes: []string{"write:admin", "write:repository"}})
	sa := orm.New[schema.User](db)
	sa.Owner, sa.Name, sa.Email, sa.Type = "acme", "ci-bot", "ci-bot@acme.example", schema.ServiceAccount
	sa.SetId("acme/ci-bot")
	if err := sa.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	subject := directSubjectToken(t, db, "cert-hanzo-console", "acme", "ci-bot")

	status, tok := exchange(t, app, "hanzo-console", "top-secret", url.Values{
		"subject_token": {subject},
		"resource":      {"https://git.hanzo.ai"},
		"scope":         {"write:admin write:repository"},
	})
	if refusedScope(t, status, tok) {
		return
	}
	access, _ := tok["access_token"].(string)
	claims, err := verifyToken(context.Background(), db, access)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sub=%q owner=%q type=%q azp=%q aud=%v scope=%q", claims.Subject, claims.Owner, claims.Type, claims.Azp, claims.Audience, claims.Scope)
	if claims.Type == schema.Program && claims.Azp == "hanzo-console" && claims.Subject != "admin/hanzo-console" && hasScope(claims.Scope, "write:admin") {
		t.Errorf("IAM signed write:admin on an application-typed token whose subject %q is not the platform application", claims.Subject)
	}
}

// The same for an admin-org service account through an adminMintAllowed client:
// no token with owner admin, type application and write:admin is signed for a
// subject other than the platform application.
func TestRedR6_ExchangeOfAnAdminOrgServiceAccountPassesTheOwnerGate(t *testing.T) {
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "hanzo-console")
	t.Setenv("IAM_ADMIN_TOKEN_EXCHANGE_APPS", "hanzo-console")
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret", platform: true,
		scopes: []string{"write:admin"}})
	sa := orm.New[schema.User](db)
	sa.Owner, sa.Name, sa.Email, sa.Type = "admin", "deploy-bot", "deploy-bot@hanzo.ai", schema.ServiceAccount
	sa.SetId("admin/deploy-bot")
	if err := sa.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	subject := directSubjectToken(t, db, "cert-hanzo-console", "admin", "deploy-bot")
	status, tok := exchange(t, app, "hanzo-console", "top-secret", url.Values{
		"subject_token": {subject}, "resource": {"https://git.hanzo.ai"}, "scope": {"write:admin"},
	})
	if refusedScope(t, status, tok) {
		return
	}
	claims, err := verifyToken(context.Background(), db, tok["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sub=%q owner=%q type=%q azp=%q aud=%v scope=%q", claims.Subject, claims.Owner, claims.Type, claims.Azp, claims.Audience, claims.Scope)
	if claims.Type == schema.Program && claims.Owner == "admin" && hasScope(claims.Scope, "write:admin") {
		t.Errorf("a service account's exchanged token carries owner admin + write:admin: forge release A appAdmin reads it as site administration")
	}
}

// refusedScope reports whether a token endpoint answered 400 invalid_scope; any
// other refusal fails the test.
func refusedScope(t *testing.T, status int, body map[string]any) bool {
	t.Helper()
	switch {
	case status == 400 && body["error"] == "invalid_scope":
		return true
	case status != 200:
		t.Fatalf("exchange: %d %v, want 400 invalid_scope", status, body)
	}
	return false
}
