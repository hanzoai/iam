// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package authz_test

import (
	"context"
	"encoding/pem"
	"io"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/authz"
	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/principal"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
)

type benchTargetInput struct {
	Owner string
	Name  string
	Extra string
}

func BenchmarkAuthorizeDecodedTarget(b *testing.B) {
	p := &principal.Principal{Org: "hanzo", User: "boss", Admin: true}
	ctx := principal.Bind(context.Background(), p)
	op := zip.Op{Method: "POST", Path: "/v1/iam/applications"}
	in := &benchTargetInput{Owner: "hanzo", Name: "console"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec, err := authz.Authorize(ctx, op, in)
		if err != nil || dec.Effect != zip.Allow {
			b.Fatalf("Authorize: dec=%+v err=%v", dec, err)
		}
	}
}

func BenchmarkGuardBearerHTTP(b *testing.B) {
	_ = schema.Kinds()
	b.Setenv("IAM_ISSUER", "https://hanzo.id")
	b.Setenv("IAM_ISSUER_MAP", "")
	b.Setenv("IAM_ACCEPTED_ISSUERS", "")
	b.Setenv("IAM_DEV_HOST_RELATIVE", "")
	if err := oidc.InitIssuerResolver(); err != nil {
		b.Fatalf("InitIssuerResolver: %v", err)
	}

	key := trustKey()
	dir := b.TempDir()
	db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
		Path:   filepath.Join(dir, "authz_bench.db"),
		Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
	})
	if err != nil {
		b.Fatalf("open sqlite: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	pemBytes := mldsaPrivToPEM(key)
	keyring.Set(signingKid, pemBytes)
	b.Cleanup(func() { keyring.Forget(signingKid) })

	c := orm.New[schema.Cert](db)
	c.SetId("admin/" + signingKid)
	c.Owner = "admin"
	c.Name = signingKid
	c.Scope = "JWT"
	c.Type = "x509"
	c.CryptoAlgorithm = schema.AlgMLDSA65
	if err := c.Create(); err != nil {
		b.Fatalf("seed cert: %v", err)
	}

	u := orm.New[schema.User](db)
	u.SetId("hanzo/boss")
	u.Owner = "hanzo"
	u.Name = "boss"
	u.IsAdmin = true
	if err := u.Create(); err != nil {
		b.Fatalf("seed user: %v", err)
	}

	app := zip.New(zip.Config{AppName: "authz-bench", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(app, db)
	if err := app.Build(); err != nil {
		b.Fatalf("build: %v", err)
	}

	tok := jwt.NewWithClaims(oidc.SigningMethodMLDSA65, jwt.MapClaims{
		"tokenType": "access-token",
		"iss":       "https://hanzo.id",
		"aud":       "hanzo-test",
		"sub":       "hanzo/boss",
		"iat":       time.Now().Add(-time.Minute).Unix(),
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = signingKid
	bearer, err := tok.SignedString(key)
	if err != nil {
		b.Fatalf("sign: %v", err)
	}
	authHeader := "Bearer " + bearer

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("GET", "/v1/iam/users/hanzo/boss", nil)
		req.Host = "hanzo.id"
		req.Header.Set("Authorization", authHeader)
		resp, err := testhttp.Do(app, req)
		if err != nil {
			b.Fatalf("GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
}

func mldsaPrivToPEM(key interface{ Bytes() []byte }) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PRIVATE KEY", Bytes: key.Bytes()}))
}
