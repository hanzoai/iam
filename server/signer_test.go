// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/pkg/schema"
	iamserver "hanzo.ai/iam/server"
)

type kmsMockSigner struct {
	sk *mldsa.PrivateKey
}

func (k kmsMockSigner) Public() crypto.PublicKey { return k.sk.PublicKey() }
func (k kmsMockSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("ML-DSA-65 signs raw messages without pre-hashing")
	}
	return k.sk.SignDeterministic(msg, nil)
}

type kmsMockProvider struct {
	sk   *iamserver.SigningKey
	pubs []iamserver.PublicKey
	err  error
}

func (p *kmsMockProvider) ActiveSigner(_ context.Context, kid string) (*iamserver.SigningKey, error) {
	if p.err != nil {
		return nil, p.err
	}
	if p.sk == nil || (kid != "" && p.sk.Kid != kid) {
		return nil, iamserver.ErrNoKey
	}
	return p.sk, nil
}

func (p *kmsMockProvider) PublicKeys(_ context.Context) ([]iamserver.PublicKey, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.pubs, nil
}

// Embedded KMS KeyProvider enables JWT signing, RequireSigning, and JWKS HTTP
// serving on NewApp(nil) with ZERO SQL store and ZERO $IAM_SIGNING_KEYS files,
// while non-JWKS routes still fail closed with 503 iam_no_store.
func TestUseKeyProvider_NilDB_JWKSAndJWTSigning(t *testing.T) {
	t.Setenv(keyring.EnvDir, "")
	t.Setenv("IAM_ISSUER", "https://hanzo.id")
	t.Setenv("IAM_ISSUER_MAP", "")
	t.Setenv("IAM_FEDERATION_ORIGIN_MAP", "")
	t.Setenv("IAM_DEV_HOST_RELATIVE", "")
	if err := iamserver.RequireIssuer(); err != nil {
		t.Fatalf("RequireIssuer: %v", err)
	}
	ctx := context.Background()

	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const kid = "cert-hanzo-mldsa65"
	kp := &kmsMockProvider{
		sk: &iamserver.SigningKey{
			Kid:    kid,
			Alg:    schema.AlgMLDSA65,
			Signer: kmsMockSigner{sk: sk},
		},
		pubs: []iamserver.PublicKey{
			{
				Kid: kid,
				Alg: schema.AlgMLDSA65,
				Key: sk.PublicKey(),
			},
		},
	}

	iamserver.UseKeyProvider(kp)
	t.Cleanup(func() { iamserver.UseKeyProvider(nil) })

	// Boot check passes with db == nil and zero $IAM_SIGNING_KEYS.
	if err := iamserver.RequireSigning(ctx, nil); err != nil {
		t.Fatalf("RequireSigning(nil db) with KeyProvider failed: %v", err)
	}

	// NewApp(nil) serves JWKS from KeyProvider while keeping non-JWKS routes 503.
	app := iamserver.NewApp(nil)

	for _, path := range []string{"/v1/iam/.well-known/jwks", "/.well-known/jwks.json"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Origin", "https://unregistered.example")
		res, err := app.Test(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatalf("read %s body: %v", path, err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200 (body=%s)", path, res.StatusCode, string(body))
		}
		if res.Header.Get("ETag") == "" {
			t.Fatalf("GET %s missing ETag", path)
		}

		var doc struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("decode JWKS %s: %v", path, err)
		}
		if len(doc.Keys) != 1 || doc.Keys[0]["kid"] != kid || doc.Keys[0]["kty"] != "MLDSA" || doc.Keys[0]["alg"] != "MLDSA65" {
			t.Fatalf("GET %s unexpected JWKS: %+v", path, doc.Keys)
		}

		// Mint a JWT via ActiveSigner (zero SQL) and verify against the JWKS `x`.
		signer, err := iamserver.ActiveSigner(ctx, "", "https://hanzo.id")
		if err != nil {
			t.Fatalf("ActiveSigner: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		testApplication := &schema.Application{Organization: "hanzo", ClientId: "hanzo-cloud"}
		tok, err := signer.Sign(testApplication, iamserver.Identity{
			Id:   "hanzo/service",
			Name: "service",
			Type: schema.Program,
		}, "openid", "", time.Hour, now)
		if err != nil {
			t.Fatalf("signer.Sign: %v", err)
		}

		xBytes, err := base64.RawURLEncoding.DecodeString(doc.Keys[0]["x"].(string))
		if err != nil {
			t.Fatalf("decode x: %v", err)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), xBytes)
		if err != nil {
			t.Fatalf("parse ML-DSA-65 public key: %v", err)
		}
		var claims iamserver.Claims
		if _, err := jwt.ParseWithClaims(tok, &claims, func(*jwt.Token) (any, error) {
			return pub, nil
		}, jwt.WithValidMethods([]string{schema.AlgMLDSA65})); err != nil {
			t.Fatalf("verify minted JWT against JWKS key: %v", err)
		}
		if claims.Subject != "hanzo/service" || claims.Issuer != "https://hanzo.id" {
			t.Fatalf("unexpected verified claims: %+v", claims)
		}
		// Also verifies end-to-end through IAM's own VerifyToken path with db == nil.
		verified, err := oidc.VerifyToken(ctx, nil, tok)
		if err != nil {
			t.Fatalf("oidc.VerifyToken(nil db): %v", err)
		}
		if verified.Subject != "hanzo/service" || verified.Issuer != "https://hanzo.id" {
			t.Fatalf("unexpected oidc.VerifyToken claims: %+v", verified)
		}
	}

	// Non-JWKS routes on NewApp(nil) still fail closed with 503 iam_no_store.
	res, err := app.Test(httptest.NewRequest(http.MethodGet, "/v1/iam/users", nil))
	if err != nil {
		t.Fatalf("GET /v1/iam/users: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /v1/iam/users status = %d, want 503", res.StatusCode)
	}
}

// RequireSigning fails closed on broken, mismatched, or disallowed KeyProviders.
func TestRequireSigning_KeyProviderFailClosed(t *testing.T) {
	ctx := context.Background()
	skA, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	skB, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		iamserver.UseKeyProvider(nil)
		iamserver.SetCryptoPolicy(iamserver.CryptoPolicy{})
	})

	t.Run("provider error", func(t *testing.T) {
		iamserver.UseKeyProvider(&kmsMockProvider{err: errors.New("kms sealed")})
		if err := iamserver.RequireSigning(ctx, nil); err == nil || !strings.Contains(err.Error(), "kms sealed") {
			t.Fatalf("err = %v, want kms sealed error", err)
		}
	})

	t.Run("active signer absent from public keys", func(t *testing.T) {
		iamserver.UseKeyProvider(&kmsMockProvider{
			sk:   &iamserver.SigningKey{Kid: "cert-a", Signer: skA},
			pubs: []iamserver.PublicKey{{Kid: "cert-other", Key: skB.PublicKey()}},
		})
		if err := iamserver.RequireSigning(ctx, nil); err == nil || !strings.Contains(err.Error(), "absent") {
			t.Fatalf("err = %v, want absent-from-public-keys refusal", err)
		}
	})

	t.Run("public key disagrees with active signer", func(t *testing.T) {
		iamserver.UseKeyProvider(&kmsMockProvider{
			sk:   &iamserver.SigningKey{Kid: "cert-a", Signer: skA},
			pubs: []iamserver.PublicKey{{Kid: "cert-a", Key: skB.PublicKey()}},
		})
		if err := iamserver.RequireSigning(ctx, nil); err == nil || !strings.Contains(err.Error(), "disagree") {
			t.Fatalf("err = %v, want mismatch refusal", err)
		}
	})

	t.Run("legacy RSA key refused under Pure-PQ default", func(t *testing.T) {
		iamserver.SetCryptoPolicy(iamserver.CryptoPolicy{})
		iamserver.UseKeyProvider(&kmsMockProvider{
			sk:   &iamserver.SigningKey{Kid: "cert-rsa", Alg: "RS256", Signer: rsaKey},
			pubs: []iamserver.PublicKey{{Kid: "cert-rsa", Alg: "RS256", Key: &rsaKey.PublicKey}},
		})
		if err := iamserver.RequireSigning(ctx, nil); err == nil {
			t.Fatal("legacy RSA KeyProvider passed under Pure-PQ default")
		}
	})

	t.Run("nil db without provider fails closed", func(t *testing.T) {
		iamserver.UseKeyProvider(nil)
		if err := iamserver.RequireSigning(ctx, nil); err == nil {
			t.Fatal("nil db with no KeyProvider passed RequireSigning")
		}
	})
}
