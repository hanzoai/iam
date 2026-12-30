// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFactoryReleaseSQLOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims.db")
	open := func() *sql.DB {
		t.Helper()
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		db.SetMaxOpenConns(1)
		if _, err = db.ExecContext(t.Context(), "PRAGMA busy_timeout=5000"); err != nil {
			t.Fatal(err)
		}
		return db
	}
	testFactoryReleaseSQLOnce(t, open(), open())
}

// Reused with two independent native SQL pools in the isolated service test.
func testFactoryReleaseSQLOnce(t *testing.T, a, b *sql.DB) {
	t.Helper()
	ctx := t.Context()
	p, key, rev, claims := factoryFixture(t)
	raw := signFactoryFixture(t, claims, key, nil)
	stores := []FactoryReleaseSQLStore{{DB: a}, {DB: b}}
	consume := func(store FactoryReleaseStore, head, proof string) (*FactoryRelease, error) {
		return ConsumeFactoryReleaseOnce(ctx, store, p, head, proof)
	}
	// No schema mutation or fallback if the operator has not provisioned it.
	for _, store := range []FactoryReleaseStore{nil, FactoryReleaseSQLStore{}, stores[0]} {
		if receipt, err := consume(store, rev, raw); receipt != nil || !errors.Is(err, errClaimUnavailable) {
			t.Fatalf("unavailable store yielded receipt=%v error=%v", receipt != nil, err)
		}
	}
	if _, err := a.ExecContext(ctx, FactoryReleaseReplayDDL); err != nil {
		t.Fatal(err)
	}
	if receipt, err := consume(stores[0], strings.Repeat("c", 40), raw); receipt != nil || !errors.Is(err, errFactoryProof) {
		t.Fatal("invalid protected revision reached claim")
	}
	testFactoryTransaction(t, a, b)
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, 8)
	for i := range cap(results) {
		wg.Go(func() {
			<-start
			receipt, err := consume(stores[i%2], rev, raw)
			if (err == nil) != (receipt != nil) {
				err = errors.New("inconsistent receipt")
			}
			results <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, errAssertionReplayed) {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatalf("got %d successful claims", winners)
	}
	// Renewing a signature for a task never replaces its first claim.
	if _, err := a.ExecContext(ctx, "UPDATE factory_release_claims SET expires_unix = 1"); err != nil {
		t.Fatal(err)
	}
	at := nowFunc().Unix()
	claims["iat"], claims["nbf"], claims["exp"] = at, at, at+60
	if receipt, err := consume(stores[1], rev, signFactoryFixture(t, claims, key, nil)); receipt != nil || !errors.Is(err, errAssertionReplayed) {
		t.Fatal("renewal replay")
	}
	// Simulate a lost reply after a durable write. It must never be
	// reinterpreted as a successful admission by the caller or a replica.
	claims["jti"] = "factory:91001:92001:92002:93005:94006"
	claims["task_id"] = "94006"
	claims["sub"] = strings.ReplaceAll(claims["sub"].(string), "94005", "94006")
	raw = signFactoryFixture(t, claims, key, nil)
	if receipt, err := consume(lostFactoryReply{stores[0]}, rev, raw); receipt != nil || !errors.Is(err, errClaimUnavailable) {
		t.Fatalf("lost reply error=%v", err)
	}
	if receipt, err := consume(stores[1], rev, raw); receipt != nil || !errors.Is(err, errAssertionReplayed) {
		t.Fatalf("second replica error=%v", err)
	}
}

func testFactoryTransaction(t *testing.T, a, b *sql.DB) {
	t.Helper()
	ctx := t.Context()
	p, key, rev, claims := factoryFixture(t)
	claims["task_id"] = "94007"
	claims["sub"] = strings.ReplaceAll(claims["sub"].(string), "94005", "94007")
	claims["jti"] = "factory:91001:92001:92002:93005:94007"
	raw := signFactoryFixture(t, claims, key, nil)
	if _, err := a.ExecContext(ctx, "CREATE TABLE release_test_builds (build_id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		tx, err := a.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if receipt, err := ConsumeFactoryReleaseOnce(ctx, FactoryReleaseSQLStore{Tx: tx, DB: b}, p, rev, raw); receipt != nil || err == nil {
			t.Fatal("mixed pool and transaction accepted")
		}
		if receipt, err := ConsumeFactoryReleaseOnce(ctx, FactoryReleaseSQLStore{Tx: tx}, p, rev, raw); receipt == nil || err != nil {
			t.Fatalf("transactional claim %v", err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO release_test_builds (build_id) VALUES ($1)", "synthetic"); err != nil {
			t.Fatal(err)
		}
		want := 0
		if commit {
			err = tx.Commit()
			want = 1
		} else {
			err = tx.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"SELECT COUNT(*) FROM release_test_builds", "SELECT COUNT(*) FROM factory_release_claims"} {
			var n int
			if err = b.QueryRowContext(ctx, q).Scan(&n); err != nil || n != want {
				t.Fatalf("after commit=%v, got %d, want %d, error %v", commit, n, want, err)
			}
		}
		if receipt, err := ConsumeFactoryReleaseOnce(ctx, FactoryReleaseSQLStore{Tx: tx}, p, rev, raw); receipt != nil || err == nil {
			t.Fatal("closed transaction accepted")
		}
	}
	if receipt, err := ConsumeFactoryReleaseOnce(ctx, FactoryReleaseSQLStore{DB: b}, p, rev, raw); receipt != nil || !errors.Is(err, errAssertionReplayed) {
		t.Fatal("committed claim replayed")
	}
}

type lostFactoryReply struct{ FactoryReleaseSQLStore }

func (s lostFactoryReply) ClaimFactoryRelease(ctx context.Context, issuer, jti string, exp time.Time) (bool, error) {
	won, err := s.FactoryReleaseSQLStore.ClaimFactoryRelease(ctx, issuer, jti, exp)
	if err != nil || !won {
		return won, err
	}
	return true, context.DeadlineExceeded
}
