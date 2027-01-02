// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

const (
	localDevCertName = "cert-local-dev"
	localDevOrgName  = "hanzo"
	localDevAppName  = "hanzo-dev"
)

// shouldBootstrapLocalDev reports whether standalone `iam serve` was invoked
// on a local workstation with zero deployment configuration (embedded SQLite,
// no --init-data, no IAM_ISSUER / IAM_ISSUER_MAP / IAM_SIGNING_KEYS, no
// explicit IAM_DEV_HOST_RELATIVE override, and outside Kubernetes/containers).
// Production pods, containers, and partially configured deployments return
// false so server.RequireIssuer and server.RequireSigning still fail closed.
func shouldBootstrapLocalDev(storeBackend, initData string) bool {
	if storeBackend != "" && storeBackend != "sqlite" {
		return false
	}
	if strings.TrimSpace(initData) != "" {
		return false
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" || inContainer() {
		return false
	}
	for _, key := range []string{"IAM_ISSUER", "IAM_ISSUER_MAP", keyring.EnvDir, "IAM_DEV_HOST_RELATIVE"} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return false
		}
	}
	return true
}

func inContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// bootstrapLocalDev prepares a self-contained local developer environment for
// zero-env `iam serve`:
//
//   - enables host-relative loopback issuers (IAM_DEV_HOST_RELATIVE=1),
//   - creates or reuses a durable FIPS 204 ML-DSA-65 signing key next to the
//     SQLite database (<dbDir>/keys/cert-local-dev, 0600) and points
//     IAM_SIGNING_KEYS at that directory, and
//   - idempotently seeds the local hanzo org, ML-DSA-65 signing cert (owned by
//     the reserved admin org), and hanzo-dev application (new-only).
func bootstrapLocalDev(ctx context.Context, db orm.DB, dbPath string) error {
	keysDir := filepath.Join(filepath.Dir(dbPath), "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return fmt.Errorf("local dev keys dir: %w", err)
	}
	keyPath := filepath.Join(keysDir, localDevCertName)
	pubPEM, createdKey, err := ensureLocalDevMLDSA65Key(keyPath)
	if err != nil {
		return fmt.Errorf("local dev signing key: %w", err)
	}

	if err := ensureLocalDevSealKey(filepath.Join(keysDir, keyring.Seal)); err != nil {
		return fmt.Errorf("local dev seal key: %w", err)
	}

	if err := os.Setenv("IAM_DEV_HOST_RELATIVE", "1"); err != nil {
		return fmt.Errorf("set IAM_DEV_HOST_RELATIVE: %w", err)
	}
	if err := os.Setenv(keyring.EnvDir, keysDir); err != nil {
		return fmt.Errorf("set %s: %w", keyring.EnvDir, err)
	}

	now := time.Now().UTC().Format(time.RFC3339)

	if _, err := orm.Get[schema.Organization](db, policy.AdminOrg+"/"+localDevOrgName); orm.IsNotFound(err) {
		org := orm.New[schema.Organization](db)
		org.Owner = policy.AdminOrg
		org.Name = localDevOrgName
		org.DisplayName = "Hanzo"
		org.CreatedTime = now
		org.SetId(policy.AdminOrg + "/" + localDevOrgName)
		if err := org.CreateCtx(ctx); err != nil {
			return fmt.Errorf("seed local dev org: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("check local dev org: %w", err)
	}

	if _, err := orm.Get[schema.Cert](db, policy.AdminOrg+"/"+localDevCertName); orm.IsNotFound(err) {
		cert := orm.New[schema.Cert](db)
		cert.Owner = policy.AdminOrg
		cert.Name = localDevCertName
		cert.DisplayName = "Local Dev ML-DSA-65"
		cert.CreatedTime = now
		cert.Scope = "JWT"
		cert.Type = schema.AlgMLDSA65
		cert.CryptoAlgorithm = schema.AlgMLDSA65
		cert.ExpireInYears = 10
		cert.ExpireTime = time.Now().UTC().AddDate(10, 0, 0).Format(time.RFC3339)
		cert.Certificate = pubPEM
		cert.SetId(policy.AdminOrg + "/" + localDevCertName)
		if err := cert.CreateCtx(ctx); err != nil {
			return fmt.Errorf("seed local dev cert: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("check local dev cert: %w", err)
	}

	if _, err := orm.Get[schema.Application](db, policy.AdminOrg+"/"+localDevAppName); orm.IsNotFound(err) {
		app := orm.New[schema.Application](db)
		app.Owner = policy.AdminOrg
		app.Name = localDevAppName
		app.DisplayName = "Hanzo Local Dev"
		app.CreatedTime = now
		app.ClientId = localDevAppName
		app.Organization = localDevOrgName
		app.Cert = localDevCertName
		app.EnablePassword = true
		app.SetId(policy.AdminOrg + "/" + localDevAppName)
		if err := app.CreateCtx(ctx); err != nil {
			return fmt.Errorf("seed local dev app: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("check local dev app: %w", err)
	}

	action := "reusing"
	if createdKey {
		action = "generated"
	}
	fmt.Fprintf(os.Stderr, "iam: local dev mode (zero-env SQLite) — host-relative issuer, %s ML-DSA-65 key at %s\n", action, keyPath)
	return nil
}

// ensureLocalDevSealKey writes a random seal key once and keeps it: a new one
// would close every credential already sealed in the dev database.
func ensureLocalDevSealKey(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	_, err = fmt.Fprintf(f, "local %s\n", base64.StdEncoding.EncodeToString(raw))
	return errors.Join(err, f.Close())
}

func ensureLocalDevMLDSA65Key(keyPath string) (pubPEM string, created bool, err error) {
	if raw, readErr := os.ReadFile(keyPath); readErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
		block, _ := pem.Decode(raw)
		if block == nil {
			return "", false, fmt.Errorf("existing key %s is not valid PEM", keyPath)
		}
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), block.Bytes)
		if err != nil {
			return "", false, fmt.Errorf("parse existing ML-DSA-65 key %s: %w", keyPath, err)
		}
		pub := pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PUBLIC KEY", Bytes: sk.PublicKey().Bytes()})
		return string(pub), false, nil
	}

	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", false, err
	}
	priv := pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PRIVATE KEY", Bytes: sk.Bytes()})
	if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
		return "", false, err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PUBLIC KEY", Bytes: sk.PublicKey().Bytes()})
	return string(pub), true, nil
}
