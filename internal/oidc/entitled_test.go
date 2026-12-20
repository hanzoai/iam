// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"testing"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

// A cert name an application states is checked when it is written, against the rows that
// exist then; a twin that did not exist yet could be named by any organization's admin and
// would sign for it once its row landed. The signer is the one place the name is used, so it
// asks again: the platform signs with its twin for its own organization and nobody else's.
func TestAPlatformTwinSignsOnlyForItsOwnOrganizationAndThePlatform(t *testing.T) {
	db := openTestDB(t)
	twin, _ := joseCert(t, "cert-hanzo-pq")
	persistCert(t, db, twin)
	t.Cleanup(func() { keyring.Forget("cert-hanzo-pq") })
	for _, tc := range []struct {
		owner string
		ok    bool
	}{
		{"admin", true},
		{"hanzo", true},
		{"evil", false},
		{"hanzo-labs", false},
		{"cert-hanzo", false},
	} {
		app := &schema.Application{Owner: tc.owner, Organization: tc.owner, Name: "a", Cert: "cert-hanzo-pq"}
		_, err := signerFor(context.Background(), db, app, "https://hanzo.id", origin{})
		if (err == nil) != tc.ok {
			t.Errorf("owner %q: err = %v, want signs = %v", tc.owner, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrNoSigningCert) {
			t.Errorf("owner %q: %v is not the unsignable refusal", tc.owner, err)
		}
	}
	// A platform application serving another organization signs for it.
	app := &schema.Application{Owner: "admin", Organization: "evil", Name: "a", Cert: "cert-hanzo-pq"}
	if _, err := signerFor(context.Background(), db, app, "https://hanzo.id", origin{}); err != nil {
		t.Errorf("a platform application: %v", err)
	}
}
