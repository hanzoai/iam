package authz

import (
	"testing"

	policy "github.com/hanzoai/authz"

	"github.com/hanzoai/iam/internal/principal"
)

// The "<org>-platform-kms" machine identity may READ its own org's projects —
// the grant that lets cloud's platform resolve a tenant's projects from THIS
// store instead of a second embedded database. Each wall of the grant gets its
// own negative: wrong method, wrong entity, wrong org, wrong identity.
func TestAuthorize_KMSMachineReadsOwnProjects(t *testing.T) {
	acme := &principal.Principal{Org: "acme", App: &policy.App{Name: "acme-platform-kms", Owner: "admin"}}

	if !authorize(acme, "GET", "projects", "acme", "web") {
		t.Fatal("the org's own platform-kms identity must read the org's projects")
	}
	if !authorize(acme, "GET", "projects", "acme", "") {
		t.Fatal("listing the org's projects is the same read")
	}

	// Wrong ORG: one tenant's identity can never walk another's list.
	if authorize(acme, "GET", "projects", "rival", "web") {
		t.Fatal("cross-org project read must be refused")
	}
	// Wrong METHOD: the grant is a read, never a write.
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if authorize(acme, m, "projects", "acme", "web") {
			t.Fatalf("%s on projects must be refused — the grant is read-only", m)
		}
	}
	// Wrong ENTITY: projects and nothing else.
	for _, e := range []string{"users", "organizations", "applications", "providers"} {
		if authorize(acme, "GET", e, "acme", "x") {
			t.Fatalf("the grant must not widen to %s", e)
		}
	}
	// Wrong IDENTITY: only the contract-named app. A sibling app in the same
	// org, and another org's platform-kms name, both stay refused.
	for _, app := range []string{"acme-console", "rival-platform-kms", "platform-kms"} {
		p := &principal.Principal{Org: "acme", App: &policy.App{Name: app, Owner: "admin"}}
		if authorize(p, "GET", "projects", "acme", "web") {
			t.Fatalf("app %q must not inherit the platform-kms grant", app)
		}
	}
	// An empty owner target is not admitted: the read must NAME the org so the
	// owner==p.Org pin has something to hold.
	if authorize(acme, "GET", "projects", "", "web") {
		t.Fatal("an owner-less project read must be refused")
	}
}
// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package authz_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/hanzoai/iam/internal/oidc"
)

// TestOIDC_PKCE_JWKS_EndToEnd integration test validates local OIDC discovery,
// JWKS key fetching & signature validation, org JWT minting, and KMS token acceptance/rejection.
func TestOIDC_PKCE_JWKS_EndToEnd(t *testing.T) {
	// 1. Generate RSA key pair for simulating the IAM OIDC Provider
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	pubKey := &privKey.PublicKey
	kid := "test-kid-1"

	// Encode public key parameters for JWKS
	nBytes := pubKey.N.Bytes()
	eBytes := big.NewInt(int64(pubKey.E)).Bytes()
	nStr := base64.RawURLEncoding.EncodeToString(nBytes)
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)

	// 2. Set up Mock IAM OIDC & JWKS Server (:8000 simulation)
	var iamServer *httptest.Server
	iamServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 iamServer.URL,
				"authorization_endpoint": iamServer.URL + "/oauth/authorize",
				"token_endpoint":         iamServer.URL + "/oauth/token",
				"jwks_uri":               iamServer.URL + "/oauth/jwks",
			})
		case "/oauth/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA",
						"use": "sig",
						"alg": "RS256",
						"kid": kid,
						"n":   nStr,
						"e":   eStr,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer iamServer.Close()

	// 3. Set up Mock Cloud KMS Endpoint (:8080 simulation)
	// This server verifies incoming Bearer tokens using OIDC Discovery + JWKS validation.
	var cloudServer *httptest.Server
	cloudServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/kms" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		authHeader := r.Header.Get("Authorization")
		if len(authHeader) < 7 || authHeader[:7] != "Bearer " {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"missing or malformed bearer token"}`))
			return
		}
		tokenStr := authHeader[7:]

		// Verify token using OIDC package / JWKS keyfunc
		_, err := oidc.VerifyIDToken(r.Context(), tokenStr, iamServer.URL, iamServer.URL, "cloud-client-id", "", time.Now())
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token: ` + err.Error() + `"}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK всиch ? http.StatusOK : http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","message":"kms access granted"}`))
	}))
	defer cloudServer.Close()

	// Helper to mint a signed JWT for testing
	mintJWT := func(claims jwt.MapClaims, overrideKid string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		targetKid := kid
		if overrideKid != "" {
			targetKid = overrideKid
		}
		tok.Header["kid"] = targetKid
		signed, err := tok.SignedString(privKey)
		if err != nil {
			t.Fatalf("failed to sign test token: %v", err)
		}
		return signed
	}

	ctx := context.Background()

	// Test case A: Valid Org JWT minted and accepted by /v1/kms
	validClaims := jwt.MapClaims{
		"iss": iamServer.URL,
		"sub": "user-org-admin",
		"aud": []string{"cloud-client-id"},
		"org": "hanzo",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
	validToken := mintJWT(validClaims, "")

	reqValid, err := http.NewRequestWithContext(ctx, "GET", cloudServer.URL+"/v1/kms", nil)
	if err != nil {
		t.Fatal(err)
	}
	reqValid.Header.Set("Authorization", "Bearer "+validToken)

	resp, err := http.DefaultClient.Do(reqValid)
	if err != nil {
		t.Fatalf("cloud request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 for valid token, got %d", resp.StatusCode)
	}

	// Test case B: Expired JWT should be rejected
	expiredClaims := jwt.MapClaims{
		"iss": iamServer.URL,
		"sub": "user-org-admin",
		"aud": []string{"cloud-client-id"},
		"org": "hanzo",
		"exp": time.Now().Add(-time.Hour).Unix(),
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
	}
	expiredToken := mintJWT(expiredClaims, "")

	reqExpired, _ := http.NewRequestWithContext(ctx, "GET", cloudServer.URL+"/v1/kms", nil)
	reqExpired.Header.Set("Authorization", "Bearer "+expiredToken)

	respExp, err := http.DefaultClient.Do(reqExpired)
	if err != nil {
		t.Fatalf("cloud request failed: %v", err)
	}
	defer respExp.Body.Close()

	if respExp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status 401 for expired token, got %d", respExp.StatusCode)
	}

	// Test case C: Tampered / Unknown signature key (bad kid or altered signature) should be rejected
	tamperedToken := mintJWT(validClaims, "unknown-kid")

	reqTampered, _ := http.NewRequestWithContext(ctx, "GET", cloudServer.URL+"/v1/kms", nil)
	reqTampered.Header.Set("Authorization", "Bearer "+tamperedToken)

	respTamp, err := http.DefaultClient.Do(reqTampered)
	if err != nil {
		t.Fatalf("cloud request failed: %v", err)
	}
	defer respTamp.Body.Close()

	if respTamp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status 401 for tampered/unknown-kid token, got %d", respTamp.StatusCode)
	}
}
