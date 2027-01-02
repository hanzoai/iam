// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package seal_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"sync"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/seal"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func line(id string) string {
	raw := make([]byte, 32)
	rand.Read(raw)
	return id + " " + base64.StdEncoding.EncodeToString(raw)
}

func TestCheck(t *testing.T) {
	db, err := store.Open("sqlite", filepath.Join(t.TempDir(), "check.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	held := keyring.Load(keyring.Seal)
	t.Cleanup(func() {
		keyring.Forget(keyring.Seal)
		keyring.Set(keyring.Seal, held)
	})
	first := line("one")
	keyring.Set(keyring.Seal, first)

	// Processes starting at once all accept the one value.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := seal.Check(context.Background(), db); err != nil {
				t.Errorf("check: %v", err)
			}
		}()
	}
	wg.Wait()
	rows, err := orm.TypedQuery[schema.Seal](db).GetAll(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d check values, %v", len(rows), err)
	}

	// Another key under the same id is refused, and the value stays.
	keyring.Set(keyring.Seal, line("one"))
	if err := seal.Check(context.Background(), db); err == nil {
		t.Fatal("another key passed")
	}
	// A new first line beside the old one still opens it.
	keyring.Set(keyring.Seal, line("two")+"\n"+first)
	if err := seal.Check(context.Background(), db); err != nil {
		t.Fatalf("rotated: %v", err)
	}
}
