// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"errors"
	"testing"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// The last-SuperAdmin check is only as serial as the row it locks. A deployment whose admin
// organization has no row would let two writes pass it at once, so the lock refuses rather
// than quietly taking nothing.
func TestLockOrgRefusesTheAdminOrgWithNoRow(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := context.Background()
	if err := db.RunInTransaction(ctx, func(tx orm.DB) error { return LockOrg(ctx, tx, policy.AdminOrg) }); !errors.Is(err, ErrNoAdminOrg) {
		t.Fatalf("locking an admin org with no row = %v, want ErrNoAdminOrg", err)
	}
	o := orm.New[schema.Organization](db)
	o.Owner, o.Name = "admin", policy.AdminOrg
	o.SetId("admin/" + policy.AdminOrg)
	if err := o.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.RunInTransaction(ctx, func(tx orm.DB) error { return LockOrg(ctx, tx, policy.AdminOrg) }); err != nil {
		t.Fatalf("locking the admin org once it has a row: %v", err)
	}
	// Any other org with no row stays a no-op: a minimal store is not a broken one.
	if err := db.RunInTransaction(ctx, func(tx orm.DB) error { return LockOrg(ctx, tx, "acme") }); err != nil {
		t.Fatalf("locking an org with no row: %v", err)
	}
}
