// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// orgsOf is MemberOrgRefs from a store that answers.
func orgsOf(t *testing.T, db orm.DB, u *schema.User) []schema.OrgRef {
	t.Helper()
	refs, err := MemberOrgRefs(context.Background(), db, u)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}
