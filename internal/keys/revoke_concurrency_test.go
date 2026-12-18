// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package keys

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/principal"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// TestRevoke_AtomicPreservesConcurrentPolicyEdit pauses a revocation after the
// caller's read, commits an independent policy update on the key, then resumes
// atomic revoke and asserts both the policy update and terminal Revoked state
// survive without overwriting each other.
func TestRevoke_AtomicPreservesConcurrentPolicyEdit(t *testing.T) {
	db := memDB(t)
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: "acme", User: "admin", Sudo: true})

	made, err := create(db)(ctx, &schema.Key{
		Owner:       "acme",
		Name:        "svc-policy",
		User:        "ada",
		DisplayName: "Initial",
		Scope:       "secret",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secret := made.AccessSecret

	// Simulate caller A reading the key before revoking, then pausing at a
	// barrier while caller B commits a policy update.
	readBeforePause, err := get(db)(ctx, &Ref{Owner: "acme", Name: "svc-policy"})
	if err != nil {
		t.Fatalf("get before pause: %v", err)
	}

	readDone := make(chan struct{})
	editCommitted := make(chan struct{})
	var (
		revoked *schema.Key
		revErr  error
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(readDone)
		<-editCommitted
		revoked, revErr = revoke(db)(ctx, &RevokeRequest{
			Owner:   readBeforePause.Owner,
			Name:    readBeforePause.Name,
			Revoker: "acme/secops",
		})
	}()

	<-readDone
	edited := *readBeforePause
	edited.DisplayName = "Rotated policy"
	edited.Scope = "secret:read"
	edited.ExpireTime = "2030-01-01T00:00:00Z"
	if _, err := update(db)(ctx, &edited); err != nil {
		t.Fatalf("concurrent policy update: %v", err)
	}
	close(editCommitted)
	wg.Wait()

	if revErr != nil {
		t.Fatalf("atomic revoke failed: %v", revErr)
	}
	if revoked.State != schema.KeyStateRevoked {
		t.Fatalf("state = %q, want %q", revoked.State, schema.KeyStateRevoked)
	}
	if revoked.DisplayName != "Rotated policy" || revoked.Scope != "secret:read" || revoked.ExpireTime != "2030-01-01T00:00:00Z" {
		t.Fatalf("atomic revoke overwrote concurrent policy edit: %+v", revoked)
	}
	if revoked.Revoker != "acme/secops" || revoked.RevokeTime == "" {
		t.Fatalf("revoker/revokeTime = %q / %q", revoked.Revoker, revoked.RevokeTime)
	}
	if revoked.AccessSecret != "" {
		t.Fatalf("revoked response leaked secret %q", revoked.AccessSecret)
	}
	if _, err := store.HolderByAccessKey(ctx, db, secret); store.Reason(err) != store.KeyRevoked {
		t.Fatalf("revoked credential still resolved (err=%v, reason=%q)", err, store.Reason(err))
	}
}

// TestRevoke_ConcurrentRevokesPreserveFirstAuthoritativeRevoker starts two
// independent revocations behind a barrier and asserts both see the terminal
// state carrying the FIRST authoritative revoker and revoke timestamp, and a
// third follow-up revoke leaves them untouched without writing duplicate audits.
func TestRevoke_ConcurrentRevokesPreserveFirstAuthoritativeRevoker(t *testing.T) {
	db := memDB(t)
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: "acme", User: "admin", Sudo: true})

	made, err := create(db)(ctx, &schema.Key{
		Owner:       "acme",
		Name:        "svc-race",
		User:        "ada",
		DisplayName: "Prod key",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	start := make(chan struct{})
	revokers := []string{"acme/alice", "acme/bob"}
	results := make([]*schema.Key, len(revokers))
	errs := make([]error, len(revokers))

	var wg sync.WaitGroup
	for i, actor := range revokers {
		wg.Add(1)
		go func(i int, actor string) {
			defer wg.Done()
			<-start
			results[i], errs[i] = revoke(db)(ctx, &RevokeRequest{
				Owner:   "acme",
				Name:    "svc-race",
				Revoker: actor,
			})
		}(i, actor)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent revoke[%d] (%s) failed: %v", i, revokers[i], err)
		}
		if results[i].State != schema.KeyStateRevoked {
			t.Fatalf("concurrent revoke[%d] state = %q, want Revoked", i, results[i].State)
		}
	}
	firstRevoker := results[0].Revoker
	firstTime := results[0].RevokeTime
	if firstRevoker != "acme/alice" && firstRevoker != "acme/bob" {
		t.Fatalf("unexpected winning revoker %q", firstRevoker)
	}
	if results[1].Revoker != firstRevoker || results[1].RevokeTime != firstTime {
		t.Fatalf("divergent revoker/time across concurrent revokers: (%q,%q) vs (%q,%q)",
			results[0].Revoker, results[0].RevokeTime, results[1].Revoker, results[1].RevokeTime)
	}

	// Third sequential revoke must be idempotent and preserve the first revoker.
	third, err := revoke(db)(ctx, &RevokeRequest{
		Owner:   "acme",
		Name:    "svc-race",
		Revoker: "acme/carol",
	})
	if err != nil {
		t.Fatalf("idempotent follow-up revoke failed: %v", err)
	}
	if third.Revoker != firstRevoker || third.RevokeTime != firstTime {
		t.Fatalf("follow-up revoke overwrote first revoker/time: got (%q,%q), want (%q,%q)",
			third.Revoker, third.RevokeTime, firstRevoker, firstTime)
	}
	if _, err := store.HolderByAccessKey(ctx, db, made.AccessSecret); store.Reason(err) != store.KeyRevoked {
		t.Fatalf("credential still usable after concurrent revoke: %v", err)
	}
}

// TestEdit_PausedBeforeRevokeCannotReactivateOrOverwriteRevokedKey pauses an
// ordinary edit after reading an active key, commits a revoke, then resumes the
// edit attempting to write State=Active and asserts 409 Conflict + terminal
// revoked state with no usable credential.
func TestEdit_PausedBeforeRevokeCannotReactivateOrOverwriteRevokedKey(t *testing.T) {
	db := memDB(t)
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: "acme", User: "admin", Sudo: true})

	made, err := create(db)(ctx, &schema.Key{
		Owner:       "acme",
		Name:        "svc-noreact",
		User:        "ada",
		DisplayName: "Original",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secret := made.AccessSecret

	snapshot, err := get(db)(ctx, &Ref{Owner: "acme", Name: "svc-noreact"})
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}

	editPaused := make(chan struct{})
	revokeDone := make(chan struct{})
	var (
		editErr error
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(editPaused)
		<-revokeDone
		stale := *snapshot
		stale.State = "Active"
		stale.DisplayName = "Resurrected"
		_, editErr = update(db)(ctx, &stale)
	}()

	<-editPaused
	revoked, err := revoke(db)(ctx, &RevokeRequest{
		Owner:   "acme",
		Name:    "svc-noreact",
		Revoker: "acme/security",
	})
	if err != nil {
		t.Fatalf("revoke while edit paused: %v", err)
	}
	close(revokeDone)
	wg.Wait()

	var he *zip.HTTPError
	if !errors.As(editErr, &he) || he.Status != http.StatusConflict {
		t.Fatalf("stale edit after revoke returned %v, want 409 Conflict", editErr)
	}

	stored, err := get(db)(ctx, &Ref{Owner: "acme", Name: "svc-noreact"})
	if err != nil {
		t.Fatalf("get final row: %v", err)
	}
	if stored.State != schema.KeyStateRevoked || stored.DisplayName != "Original" ||
		stored.Revoker != "acme/security" || stored.RevokeTime != revoked.RevokeTime {
		t.Fatalf("revoked row mutated by stale edit: %+v", stored)
	}
	if _, err := store.HolderByAccessKey(ctx, db, secret); store.Reason(err) != store.KeyRevoked {
		t.Fatalf("revoked credential became usable after stale edit: %v", err)
	}
}

// TestEdit_StaleUpdatedTimeRejectedWithConflict verifies conditional revision
// checking on PUT /v1/iam/keys/:owner/:name rejects a stale snapshot when
// another edit committed in between.
func TestEdit_StaleUpdatedTimeRejectedWithConflict(t *testing.T) {
	db := memDB(t)
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: "acme", User: "admin", Sudo: true})

	if _, err := create(db)(ctx, &schema.Key{
		Owner:       "acme",
		Name:        "svc-cas",
		User:        "ada",
		DisplayName: "v1",
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	snap1, err := get(db)(ctx, &Ref{Owner: "acme", Name: "svc-cas"})
	if err != nil {
		t.Fatalf("get snap1: %v", err)
	}
	snap2 := *snap1

	snap1.DisplayName = "v2"
	if _, err := update(db)(ctx, snap1); err != nil {
		t.Fatalf("first update: %v", err)
	}

	snap2.DisplayName = "stale-overwrite"
	_, err = update(db)(ctx, &snap2)
	var he *zip.HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Fatalf("stale PUT returned %v, want 409 Conflict", err)
	}

	final, err := get(db)(ctx, &Ref{Owner: "acme", Name: "svc-cas"})
	if err != nil {
		t.Fatalf("get final: %v", err)
	}
	if final.DisplayName != "v2" {
		t.Fatalf("DisplayName = %q, want %q", final.DisplayName, "v2")
	}
}

func TestRevoke_AbsentKeyReturns404(t *testing.T) {
	db := memDB(t)
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: "acme", User: "admin", Sudo: true})

	_, err := revoke(db)(ctx, &RevokeRequest{Owner: "acme", Name: "missing", Revoker: "acme/admin"})
	var he *zip.HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusNotFound {
		t.Fatalf("revoke of absent key returned %v, want 404", err)
	}
}
