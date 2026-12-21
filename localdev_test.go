// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/server"
)

func clearLocalDevEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"KUBERNETES_SERVICE_HOST",
		"IAM_ISSUER",
		"IAM_ISSUER_MAP",
		"IAM_FEDERATION_ORIGIN_MAP",
		"IAM_FEDERATION_ORIGIN",
		"IAM_DEV_HOST_RELATIVE",
		keyring.EnvDir,
	} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() { keyring.Forget(localDevCertName) })
}

func TestShouldBootstrapLocalDev(t *testing.T) {
	if inContainer() {
		t.Skip("running inside a container; local-dev auto-bootstrap intentionally stays off")
	}

	clearLocalDevEnv(t)
	if !shouldBootstrapLocalDev("sqlite", "") {
		t.Fatal("expected zero-env sqlite run to enable local dev bootstrap")
	}
	if !shouldBootstrapLocalDev("", "") {
		t.Fatal("expected default empty backend to enable local dev bootstrap")
	}

	for _, tc := range []struct {
		name    string
		backend string
		init    string
		envK    string
		envV    string
	}{
		{"non-sqlite backend", "sql", "", "", ""},
		{"explicit init-data", "sqlite", "init_data.json", "", ""},
		{"kubernetes pod", "sqlite", "", "KUBERNETES_SERVICE_HOST", "10.43.0.1"},
		{"explicit IAM_ISSUER", "sqlite", "", "IAM_ISSUER", "https://hanzo.id"},
		{"explicit IAM_ISSUER_MAP", "sqlite", "", "IAM_ISSUER_MAP", `{"hanzo.id":"https://hanzo.id"}`},
		{"explicit IAM_SIGNING_KEYS", "sqlite", "", keyring.EnvDir, "/etc/iam/keys"},
		{"explicit IAM_DEV_HOST_RELATIVE=0", "sqlite", "", "IAM_DEV_HOST_RELATIVE", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearLocalDevEnv(t)
			if tc.envK != "" {
				t.Setenv(tc.envK, tc.envV)
			}
			if shouldBootstrapLocalDev(tc.backend, tc.init) {
				t.Fatalf("shouldBootstrapLocalDev = true for %s, want false (fail closed)", tc.name)
			}
		})
	}
}

func TestBootstrapLocalDevZeroEnvBootAndRestart(t *testing.T) {
	clearLocalDevEnv(t)

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "iam.db")
	db, err := openStore("sqlite", dbPath, "")
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := bootstrapLocalDev(ctx, db, dbPath); err != nil {
		t.Fatalf("bootstrapLocalDev (first boot): %v", err)
	}
	if err := server.RequireIssuer(); err != nil {
		t.Fatalf("RequireIssuer after local dev bootstrap: %v", err)
	}
	if err := server.RequireSigning(ctx, db); err != nil {
		t.Fatalf("RequireSigning after local dev bootstrap: %v", err)
	}

	// Verify OIDC discovery + JWKS serve real ML-DSA-65 material with zero env setup.
	app := server.NewApp(db)

	discReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8000/.well-known/openid-configuration", nil)
	discResp, err := app.Fiber().Test(discReq)
	if err != nil {
		t.Fatalf("discovery request: %v", err)
	}
	defer discResp.Body.Close()
	if discResp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", discResp.StatusCode)
	}
	var disc struct {
		Issuer string   `json:"issuer"`
		Algs   []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.NewDecoder(discResp.Body).Decode(&disc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if disc.Issuer != "http://127.0.0.1:8000" {
		t.Fatalf("issuer = %q, want http://127.0.0.1:8000", disc.Issuer)
	}
	if !slices.Contains(disc.Algs, "MLDSA65") {
		t.Fatalf("id_token_signing_alg_values_supported = %v, want MLDSA65", disc.Algs)
	}

	jwksReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8000/v1/iam/.well-known/jwks", nil)
	jwksResp, err := app.Fiber().Test(jwksReq)
	if err != nil {
		t.Fatalf("jwks request: %v", err)
	}
	defer jwksResp.Body.Close()
	if jwksResp.StatusCode != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", jwksResp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kty != "MLDSA" || jwks.Keys[0].Alg != "MLDSA65" || jwks.Keys[0].Kid != localDevCertName || jwks.Keys[0].X == "" {
		t.Fatalf("unexpected jwks keys: %+v", jwks.Keys)
	}

	// Simulate a restart on the same SQLite DB + keys dir: key must be reused verbatim.
	keyBytesBefore, err := os.ReadFile(filepath.Join(dir, "keys", localDevCertName))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	keyring.Forget(localDevCertName)
	t.Setenv("IAM_DEV_HOST_RELATIVE", "")
	t.Setenv(keyring.EnvDir, "")

	if err := bootstrapLocalDev(ctx, db, dbPath); err != nil {
		t.Fatalf("bootstrapLocalDev (restart): %v", err)
	}
	if err := server.RequireIssuer(); err != nil {
		t.Fatalf("RequireIssuer after restart: %v", err)
	}
	if err := server.RequireSigning(ctx, db); err != nil {
		t.Fatalf("RequireSigning after restart: %v", err)
	}
	keyBytesAfter, err := os.ReadFile(filepath.Join(dir, "keys", localDevCertName))
	if err != nil {
		t.Fatalf("read key after restart: %v", err)
	}
	if string(keyBytesBefore) != string(keyBytesAfter) {
		t.Fatal("local dev ML-DSA-65 key changed across restart")
	}
}
