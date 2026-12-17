// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package organizations_test

import (
	"context"
	"testing"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/organizations"
	"hanzo.ai/iam/internal/principal"
)

// A well-known company's organization is created by a SuperAdmin and by nobody else.
func TestCreate_aCompanyNameIsASuperAdmins(t *testing.T) {
	api := organizations.NewOrganizationAPI(freshDB(t))
	boss := principal.Bind(context.Background(), &policy.Principal{Org: "acme", User: "boss", Admin: true})
	for _, ctx := range []context.Context{context.Background(), boss} {
		if got := code(t, must(api.Create(ctx, createIn(policy.AdminOrg, "microsoft")))); got != 400 {
			t.Errorf("Create(microsoft): status=%d, want 400", got)
		}
	}
	root := principal.Bind(context.Background(), &policy.Principal{Org: "admin", User: "root", Sudo: true})
	if _, err := api.Create(root, createIn(policy.AdminOrg, "microsoft")); err != nil {
		t.Fatalf("a SuperAdmin could not create it: %v", err)
	}
}
