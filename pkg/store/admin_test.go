// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"testing"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
)

// An organization with no row has nothing to lock, whichever organization it is: the write
// still runs, serialized by the store's own transaction, and the last-admin check that follows
// it still counts. A deployment that never filed the admin org's row must not lose every
// SuperAdmin suspension, demotion and removal to an error.
func TestLockOrgWithNoRowIsANoOp(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := context.Background()
	for _, org := range []string{policy.AdminOrg, "acme", ""} {
		if err := db.RunInTransaction(ctx, func(tx orm.DB) error { return LockOrg(ctx, tx, org) }); err != nil {
			t.Errorf("locking %q with no row = %v, want nil", org, err)
		}
	}
}
