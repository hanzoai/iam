// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"strings"
	"testing"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
)

// Onboarding founds no org named with "--", the delimiter cloud reads between an org
// and its project, and says which name to use instead.
func TestProvisionFoundsNoDelimitedOrg(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	u := orm.New[schema.User](db)
	u.Owner, u.Name, u.Id = "hanzo", "alice@example.com", "6f1c0b8e-3a2d-4b7e-9c1f-2d4e5a6b7c8d"
	if err := u.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := provision(ctx, db, claim{owner: u.Owner, name: u.Name, slug: "acme--foo", display: "Acme"})
	if err == nil || !strings.Contains(err.Error(), `"acme-foo"`) {
		t.Fatalf("provision(acme--foo) = %v, want it refused naming \"acme-foo\"", err)
	}
	if org, err := store.GetOrganizationByName(ctx, db, "acme--foo"); err != nil || org != nil {
		t.Fatalf("GetOrganizationByName(acme--foo) = %v, %v: the refused provision wrote a row", org, err)
	}
}
