// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// FactoryReleaseStore returns true only on a confirmed first durable write.
// An ambiguous outcome is an error. All replicas must share one store.
type FactoryReleaseStore interface {
	ClaimFactoryRelease(ctx context.Context, issuer, jti string, expiresAt time.Time) (bool, error)
}

// FactoryReleaseReplayDDL is a separate, operator-applied migration. Expiry
// is recorded for audit only. The signed job tuple is stable across proof
// renewals, so an expired claim is never reclaimed by this application.
const FactoryReleaseReplayDDL = `CREATE TABLE IF NOT EXISTS factory_release_claims (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_unix BIGINT NOT NULL,
    PRIMARY KEY (issuer, jti)
)`

// FactoryReleaseSQLStore is bound to exactly one native SQL pool or transaction.
// With Tx the receipt is provisional. Persist the matching build in that same
// transaction and dispatch only after a confirmed commit. On ambiguous commit
// independently recover the build by job tuple. Never replay submission.
type FactoryReleaseSQLStore struct {
	DB *sql.DB
	Tx *sql.Tx
}

var errClaimUnavailable = errors.New("IAM: Factory proof claim unavailable")

func (s FactoryReleaseSQLStore) ClaimFactoryRelease(ctx context.Context, issuer, jti string, expiresAt time.Time) (bool, error) {
	if (s.DB == nil) == (s.Tx == nil) || ctx.Err() != nil || issuer != factoryIssuer || !nowFunc().Before(expiresAt) {
		return false, errClaimUnavailable
	}
	ids := strings.Split(jti, ":")
	if len(ids) != 6 || ids[0] != "factory" {
		return false, errClaimUnavailable
	}
	for _, id := range ids[1:] {
		if !factoryID(id) {
			return false, errClaimUnavailable
		}
	}
	exec := s.DB.ExecContext
	if s.Tx != nil {
		exec = s.Tx.ExecContext
	}
	result, err := exec(ctx, `INSERT INTO factory_release_claims (issuer, jti, expires_unix)
        VALUES ($1, $2, $3) ON CONFLICT (issuer, jti) DO NOTHING`, issuer, jti, expiresAt.Unix())
	if err != nil || result == nil {
		return false, errClaimUnavailable
	}
	changed, err := result.RowsAffected()
	if err != nil || (changed != 0 && changed != 1) || ctx.Err() != nil {
		return false, errClaimUnavailable
	}
	return changed == 1, nil
}

// ConsumeFactoryReleaseOnce verifies the complete signed release before
// spending one proof through the native SQL store. An unknown result is never
// reconciled by reading the row, which could belong to another consumer.
func ConsumeFactoryReleaseOnce(ctx context.Context, store FactoryReleaseStore, p FactoryReleasePolicy, rev, raw string) (*FactoryRelease, error) {
	if store == nil {
		return nil, errClaimUnavailable
	}
	return consumeFactoryRelease(ctx, p, rev, raw, func(c *factoryClaims, _ time.Time) error {
		won, err := store.ClaimFactoryRelease(ctx, c.Issuer, c.ID, c.ExpiresAt.Time)
		if err != nil {
			return errClaimUnavailable
		}
		if !won {
			return errAssertionReplayed
		}
		return nil
	})
}
