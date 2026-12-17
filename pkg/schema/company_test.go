// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"regexp"
	"slices"
	"testing"
)

func TestCompanySlug(t *testing.T) {
	if !slices.IsSorted(companySlugs) || len(slices.Compact(slices.Clone(companySlugs))) != len(companySlugs) {
		t.Error("companySlugs must be sorted, with no name twice")
	}
	shape := regexp.MustCompile(`^[a-z0-9]+$`)
	for _, n := range companySlugs {
		if !shape.MatchString(n) || !CompanySlug(n) {
			t.Errorf("%q must be lowercase letters and digits, and held", n)
		}
		if slices.Contains(reservedSlugs, n) {
			t.Errorf("%q is in both tables; a reserved slug is refused to a SuperAdmin too", n)
		}
	}
	for _, n := range []string{"cloudflare", "cloudflare2", "cloud-flare", "github-support", "microsoft-inc", "vercel-team-2", "j-p-morgan", "3m"} {
		if !CompanySlug(n) {
			t.Errorf("%q reads as a company and is free", n)
		}
	}
	for _, n := range []string{"acme", "apple-orchard", "github-tools", "visage", "team", "support", "dave2", ""} {
		if CompanySlug(n) {
			t.Errorf("%q is refused", n)
		}
	}
	// A company that becomes a customer has an issuer like any other tenant.
	if err := TenantOrg("microsoft"); err != nil {
		t.Errorf("microsoft can hold no issuer: %v", err)
	}
}
