// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// Default lifetimes keep interactive logins alive for at least 1 week (168h)
// with a 30-day (720h) refresh window, while honoring explicit per-app
// ExpireInHours and RefreshExpireInHours overrides.
func TestTokenTTLs_DefaultsAndOverrides(t *testing.T) {
	if schema.DefaultExpireInHours != 168 {
		t.Fatalf("DefaultExpireInHours = %v, want 168 (7 days)", schema.DefaultExpireInHours)
	}
	if schema.DefaultRefreshExpireInHours != 720 {
		t.Fatalf("DefaultRefreshExpireInHours = %v, want 720 (30 days)", schema.DefaultRefreshExpireInHours)
	}

	// Unset app: 1-week access TTL and 30-day refresh TTL.
	app := &schema.Application{}
	if got, want := appTTL(app), 168*time.Hour; got != want {
		t.Fatalf("appTTL default = %v, want %v", got, want)
	}
	if got, want := refreshTTL(app), 720*time.Hour; got != want {
		t.Fatalf("refreshTTL unset = %v, want %v", got, want)
	}
	if refreshTTL(app) <= appTTL(app) {
		t.Fatal("default refresh lifetime must outlive the default access lifetime")
	}

	// Explicit short access override with unset refresh still gets 30-day refresh.
	short := &schema.Application{ExpireInHours: 1}
	if got, want := appTTL(short), time.Hour; got != want {
		t.Fatalf("appTTL explicit 1h = %v, want %v", got, want)
	}
	if got, want := refreshTTL(short), 720*time.Hour; got != want {
		t.Fatalf("refreshTTL unset with 1h access = %v, want %v", got, want)
	}

	// Explicit long access (> 720h) with unset refresh clamps refresh up to max(appTTL, 720h).
	long := &schema.Application{ExpireInHours: 1000}
	if got, want := refreshTTL(long), 1000*time.Hour; got != want {
		t.Fatalf("refreshTTL unset with 1000h access = %v, want %v", got, want)
	}

	// Explicit overrides on both fields are honored verbatim.
	custom := &schema.Application{ExpireInHours: 8, RefreshExpireInHours: 24}
	if got, want := appTTL(custom), 8*time.Hour; got != want {
		t.Fatalf("appTTL explicit 8h = %v, want %v", got, want)
	}
	if got, want := refreshTTL(custom), 24*time.Hour; got != want {
		t.Fatalf("refreshTTL explicit 24h = %v, want %v", got, want)
	}
}
