// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

func setupOIDCBench(b *testing.B) (orm.DB, *schema.Cert, *Signer, string) {
	b.Helper()
	_ = schema.Kinds()
	b.Setenv("IAM_ISSUER", "https://hanzo.id")
	b.Setenv("IAM_ISSUER_MAP", "")
	b.Setenv("IAM_ACCEPTED_ISSUERS", "")
	b.Setenv("IAM_DEV_HOST_RELATIVE", "")
	if err := InitIssuerResolver(); err != nil {
		b.Fatalf("InitIssuerResolver: %v", err)
	}

	dir := b.TempDir()
	db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
		Path:   filepath.Join(dir, "oidc_bench.db"),
		Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
	})
	if err != nil {
		b.Fatalf("open sqlite: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())
	privB64 := base64.StdEncoding.EncodeToString(sk.Bytes())

	const kid = "cert-bench-mldsa"
	keyring.Set(kid, privB64)
	b.Cleanup(func() { keyring.Forget(kid) })

	cert := orm.New[schema.Cert](db)
	cert.SetId("admin/" + kid)
	cert.Owner = "admin"
	cert.Name = kid
	cert.Scope = "JWT"
	cert.Type = "x509"
	cert.CryptoAlgorithm = schema.AlgMLDSA65
	cert.Certificate = pubB64
	if err := cert.Create(); err != nil {
		b.Fatalf("create cert: %v", err)
	}
	cert.PrivateKey = privB64

	user := orm.New[schema.User](db)
	user.SetId("hanzo/alice")
	user.Owner = "hanzo"
	user.Name = "alice"
	user.Id = "00000000-0000-4000-8000-000000000001"
	user.Email = "alice@hanzo.ai"
	if err := user.Create(); err != nil {
		b.Fatalf("create user: %v", err)
	}

	signer, err := NewSignerFromCert(cert, nil, "https://hanzo.id")
	if err != nil {
		b.Fatalf("NewSignerFromCert: %v", err)
	}

	app := &schema.Application{
		Owner:        "admin",
		Name:         "hanzo-app",
		Organization: "hanzo",
		ClientId:     "hanzo-app",
	}
	id := Identity{
		Id:            user.Id,
		Email:         user.Email,
		EmailVerified: true,
		Name:          user.Name,
		Display:       "Alice",
		Orgs: []schema.OrgRef{
			{Org: "hanzo", Role: "admin"},
			{Org: "zoo", Role: "member"},
		},
	}
	tok, err := signer.Sign(app, id, "openid profile email", "", time.Hour, time.Now())
	if err != nil {
		b.Fatalf("Sign: %v", err)
	}
	return db, cert, signer, tok
}

func BenchmarkCertPublicKeyMLDSA65(b *testing.B) {
	_, cert, _, _ := setupOIDCBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pub, _, _, err := certPublicKey(cert)
		if err != nil || pub == nil {
			b.Fatalf("certPublicKey: %v", err)
		}
	}
}

func BenchmarkMLDSASign(b *testing.B) {
	_, _, signer, _ := setupOIDCBench(b)
	app := &schema.Application{
		Owner:        "admin",
		Name:         "hanzo-app",
		Organization: "hanzo",
		ClientId:     "hanzo-app",
	}
	id := Identity{
		Id:            "00000000-0000-4000-8000-000000000001",
		Email:         "alice@hanzo.ai",
		EmailVerified: true,
		Name:          "alice",
		Display:       "Alice",
		Orgs: []schema.OrgRef{
			{Org: "hanzo", Role: "admin"},
			{Org: "zoo", Role: "member"},
		},
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := signer.Sign(app, id, "openid profile email", "", time.Hour, now); err != nil {
			b.Fatalf("Sign: %v", err)
		}
	}
}

func BenchmarkVerifyTokenMLDSA65(b *testing.B) {
	db, _, _, tok := setupOIDCBench(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := VerifyToken(ctx, db, tok)
		if err != nil || c == nil {
			b.Fatalf("VerifyToken: %v", err)
		}
	}
}

func BenchmarkJWKSPublish(b *testing.B) {
	db, _, _, _ := setupOIDCBench(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		body, etag, err := publish(ctx, db)
		if err != nil || len(body) == 0 || etag == "" {
			b.Fatalf("publish: %v", err)
		}
	}
}
