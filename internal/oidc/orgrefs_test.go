// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// orgRefs is store.MemberOrgRefs from a store that answers.
func orgRefs(t *testing.T, db orm.DB, u *schema.User) []schema.OrgRef {
	t.Helper()
	refs, err := store.MemberOrgRefs(context.Background(), db, u)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

// identityFor is identityOf from a store that answers.
func identityFor(t *testing.T, db orm.DB, u *schema.User) Identity {
	t.Helper()
	id, err := identityOf(context.Background(), db, u)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
