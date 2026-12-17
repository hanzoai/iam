// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"strings"
	"testing"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/orm"
)

// Nobody founds an org under a well-known company's name, and an account whose own name
// is one still gets an org it can sign up into.
func TestCompanyNamesAreNeverFoundedBySelfService(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	u := orm.New[schema.User](db)
	u.Owner, u.Name, u.Id = "hanzo", "cloudflare@example.com", "0f8fad5b-d9cb-469f-a165-70867728950e"
	if err := u.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := provision(ctx, db, claim{owner: u.Owner, name: u.Name, slug: "cloudflare", display: "x"})
	if err == nil || !strings.Contains(err.Error(), "reserved for the company") {
		t.Fatalf("provision(cloudflare) = %v, want it refused as a company's name", err)
	}
	slug, err := derive(ctx, db, u)
	if err != nil || !strings.HasPrefix(slug, "org-0f8fad5b") || schema.CompanySlug(slug) {
		t.Fatalf("derive = %q, %v", slug, err)
	}
}
