// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"fmt"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// SignsPQ answers whether app could mint a token signed ML-DSA-65 (the registered JOSE
// form) under the cert it names, and says why not when it could not. It asks what the
// token endpoint asks: the platform signer the application resolves to, built from
// the key this process holds for it. So it is true only where the cert is ML-DSA-65
// and the key is mounted here, which is what keeps `iam recert` from moving an
// application onto a twin that cannot sign.
//
// An organization's own cert is judged by its row: its key sits in the tenant key
// vault, which the process that runs this may not reach, and the row says whether
// that key is ML-DSA-65.
func SignsPQ(ctx context.Context, db orm.DB, app *schema.Application) error {
	if app == nil {
		return errors.New("no application")
	}
	if tenantApp(app) {
		cert, err := store.GetTenantCert(ctx, db, app.Owner, app.Cert)
		if err != nil {
			return err
		}
		if cert != nil {
			if !cert.JOSE() {
				return fmt.Errorf("the organization's cert %s is not ML-DSA-65; create a new one and set the application to it", descSafe(cert.Name))
			}
			return nil
		}
	}
	s, err := signerFor(ctx, db, app, "https://iam.invalid", origin{})
	if err != nil {
		return err
	}
	if s.alg != algJOSE {
		return fmt.Errorf("cert %s signs %s, not ML-DSA-65", descSafe(app.Cert), s.alg)
	}
	return halvesAgree(ctx, db, app)
}

// halvesAgree is the boot check for one application's cert: the key held for it is the
// key its row publishes. A pod that restarts over a pair that disagrees refuses to boot,
// and a pod that does not restart signs tokens no verifier can check.
func halvesAgree(ctx context.Context, db orm.DB, app *schema.Application) error {
	cert, err := store.GetSigningCert(ctx, db, app.Cert)
	if err != nil || cert == nil {
		return err
	}
	if agree, err := SigningHalvesAgree(cert); err != nil || !agree {
		return fmt.Errorf("the key held for cert %s is not the key the cert publishes", descSafe(app.Cert))
	}
	return nil
}
