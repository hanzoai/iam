// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package seed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// A declared application whose stored row carries a scope name outside the RFC
// 6749 §3.3 grammar (stored before the row hooks checked it) cannot be written
// again. The seed records it in Summary.Refused, leaves it as stored, and goes on:
// the next declared application still converges and no error stops the boot.
func TestRedR6_StoredBadScopeNameDoesNotStopTheSeed(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "init_data.json")
	first := `{
  "organizations": [{"owner":"admin","name":"hanzo"}],
  "applications": [
    {"owner":"admin","name":"hanzo-console","clientId":"hanzo-console","organization":"hanzo","enablePassword":true},
    {"owner":"admin","name":"hanzo-cloud","clientId":"hanzo-cloud","organization":"hanzo","enablePassword":true},
    {"owner":"admin","name":"hanzo-old","clientId":"hanzo-old","organization":"hanzo"}
  ]
}`
	_ = os.WriteFile(path, []byte(first), 0o600)
	if _, err := FromInitData(ctx, db, path); err != nil {
		t.Fatal(err)
	}
	// Rows as an earlier release stored them: written raw, past the row hooks.
	for _, id := range []string{"admin/hanzo-console", "admin/hanzo-old"} {
		app, err := orm.Get[schema.Application](db, id)
		if err != nil || app == nil {
			t.Fatalf("seeded %s: %v", id, err)
		}
		app.Scopes = []*schema.ScopeItem{{Name: "read:repository "}}
		if _, err := db.Put(ctx, app.Key(), app); err != nil {
			t.Fatal(err)
		}
	}
	// hanzo-console's policy changes, hanzo-cloud's too, and hanzo-old is no
	// longer declared, so markPlatform would unmark it.
	next := `{
  "organizations": [{"owner":"admin","name":"hanzo"}],
  "applications": [
    {"owner":"admin","name":"hanzo-console","clientId":"hanzo-console","organization":"hanzo","enablePassword":true,"enableSignUp":true},
    {"owner":"admin","name":"hanzo-cloud","clientId":"hanzo-cloud","organization":"hanzo","enablePassword":true,"enableSignUp":true}
  ]
}`
	_ = os.WriteFile(path, []byte(next), 0o600)
	sum, err := FromInitData(ctx, db, path)
	if err != nil {
		t.Fatalf("seed over a stored bad scope name: %v", err)
	}
	t.Logf("refused: %q", sum.Refused)
	for _, id := range []string{"admin/hanzo-console", "admin/hanzo-old"} {
		if !slicesHas(sum.Refused, id+": ") {
			t.Errorf("Refused = %q, want an entry for %s", sum.Refused, id)
		}
	}
	console, _ := orm.Get[schema.Application](db, "admin/hanzo-console")
	if console.EnableSignUp || console.Scopes[0].Name != "read:repository " || !console.Platform {
		t.Errorf("hanzo-console was written: signUp=%v scopes=%v platform=%v", console.EnableSignUp, console.Scopes, console.Platform)
	}
	if cloud, _ := orm.Get[schema.Application](db, "admin/hanzo-cloud"); !cloud.EnableSignUp || !cloud.Platform {
		t.Errorf("hanzo-cloud did not converge: signUp=%v platform=%v", cloud.EnableSignUp, cloud.Platform)
	}
}

func slicesHas(lines []string, prefix string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) && strings.Contains(l, "scope-token") {
			return true
		}
	}
	return false
}
