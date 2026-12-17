// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package organizations_test

import (
	"context"
	"strings"
	"testing"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/organizations"
	"hanzo.ai/iam/internal/principal"
)

// No new organization is named with "--", the delimiter cloud reads between an org
// and its project, not even by a SuperAdmin; the refusal names the spelling to use.
func TestCreate_aNewNameHoldsNoDelimiter(t *testing.T) {
	api := organizations.NewOrganizationAPI(freshDB(t))
	root := principal.Bind(context.Background(), &policy.Principal{Org: "admin", User: "root", Sudo: true})
	_, err := api.Create(root, createIn(policy.AdminOrg, "acme--foo"))
	if got := code(t, err); got != 400 || !strings.Contains(err.Error(), `"acme-foo"`) {
		t.Fatalf("Create(acme--foo): status=%d err=%v, want 400 naming \"acme-foo\"", got, err)
	}
	if got := code(t, must(api.Get(root, &organizations.GetOrganizationInput{Owner: policy.AdminOrg, Name: "acme--foo"}))); got != 404 {
		t.Fatalf("Get(acme--foo): status=%d, want 404: the refused create wrote a row", got)
	}
	if _, err := api.Create(root, createIn(policy.AdminOrg, "acme-foo")); err != nil {
		t.Fatalf("Create(acme-foo), the spelling the refusal names: %v", err)
	}
}

// An organization's name never changes, so no write moves one onto a "--" name, and
// one that already holds "--" keeps it and keeps being updated under it.
func TestUpdate_neverRenamesOntoTheDelimiter(t *testing.T) {
	db := freshDB(t)
	api := organizations.NewOrganizationAPI(db)
	ctx := context.Background()
	put(t, db, "acme")
	put(t, db, "old--org")

	if got := code(t, must(api.Update(ctx, updateIn(policy.AdminOrg, "acme--foo")))); got != 404 {
		t.Fatalf("Update(acme--foo): status=%d, want 404", got)
	}
	if got := code(t, must(api.Get(ctx, &organizations.GetOrganizationInput{Owner: policy.AdminOrg, Name: "acme--foo"}))); got != 404 {
		t.Fatalf("Get(acme--foo): status=%d, want 404: an update wrote a new name", got)
	}
	in := updateIn(policy.AdminOrg, "old--org")
	in.DisplayName = "Old Org"
	if _, err := api.Update(ctx, in); err != nil {
		t.Fatalf("Update(old--org): %v, want an org that holds \"--\" kept", err)
	}
	got, err := api.Get(ctx, &organizations.GetOrganizationInput{Owner: policy.AdminOrg, Name: "old--org"})
	if err != nil || got.Name != "old--org" || got.DisplayName != "Old Org" {
		t.Fatalf("Get(old--org) = %+v, %v", got, err)
	}
}
