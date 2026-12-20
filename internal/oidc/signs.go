// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Signs says why app could not mint a token under the cert it names, or nil when it
// could. It is the question the token endpoint asks (signerFor), asked of the process
// that holds the keys: the platform signer the application resolves to, built from the
// key this process holds for it, or an organization's own signer, built from the key
// its vault gives under the organization's issuer.
func Signs(ctx context.Context, db orm.DB, app *schema.Application) error {
	if app == nil {
		return errors.New("no application")
	}
	_, err := signerFor(ctx, db, app, "https://iam.invalid", origin{})
	return err
}

// SignsPQ is [Signs] and the token is ML-DSA-65 (the registered JOSE form) under a key
// the cert row publishes. So it is true only where the cert is ML-DSA-65, the key is
// held here and is the one the JWKS carries, which is what keeps `iam recert` from
// moving an application onto a twin that cannot sign: a pod that restarted over a pair
// that disagrees would refuse to boot, and one that did not would sign what nothing
// verifies.
func SignsPQ(ctx context.Context, db orm.DB, app *schema.Application) error {
	if app == nil {
		return errors.New("no application")
	}
	s, err := signerFor(ctx, db, app, "https://iam.invalid", origin{})
	if err != nil {
		return err
	}
	if s.alg != algJOSE {
		return fmt.Errorf("cert %s signs %s, not ML-DSA-65", descSafe(app.Cert), s.alg)
	}
	cert, err := store.GetSigningCert(ctx, db, app.Cert)
	if err != nil || cert == nil {
		// An organization's own cert has no platform row: its key is the vault's.
		return err
	}
	if cert.Certificate == "" {
		// Nothing pinned says every pod holds the same key: each would publish what
		// its own mount has, and a pod that held another would sign what the others
		// do not verify.
		return fmt.Errorf("cert %s publishes no key: pin its public JWK in the row", descSafe(app.Cert))
	}
	if agree, err := SigningHalvesAgree(cert); err != nil || !agree {
		return fmt.Errorf("the key held for cert %s is not the key the cert publishes", descSafe(app.Cert))
	}
	return nil
}

// Twin is the ML-DSA-65 cert that replaces a platform cert: its name with a trailing
// `-mldsa65` taken off and `-pq` put on, so `cert-hanzo` and `cert-hanzo-mldsa65` both
// give `cert-hanzo-pq`.
func Twin(name string) string { return strings.TrimSuffix(name, "-mldsa65") + "-pq" }

// BirthCert is the cert a new application of org is created naming: the organization's
// twin when this process signs ML-DSA-65 with it, the organization's own cert otherwise.
// An application born on a cert that `iam recert` is about to retire is one more row for
// it to move, and one that signs RS256 for as long as nobody reruns it.
func BirthCert(ctx context.Context, db orm.DB, org string) string {
	own := "cert-" + org
	probe := &schema.Application{Owner: org, Organization: org, Name: "birth", Cert: Twin(own)}
	if SignsPQ(ctx, db, probe) == nil {
		return probe.Cert
	}
	return own
}
