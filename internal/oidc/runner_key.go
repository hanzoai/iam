// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

// The runner key: the one key a runner's access token is signed with, and a key the
// JWKS never publishes (schema.CertRunner).
//
// A runner's access token names a person, and every service that checks a signature
// against the public JWKS reads such a token as that person. The token goes where a
// job can read it, so it must be good for nothing but the runner protocol. It is
// signed under a key no public verifier holds, which makes each of them refuse it by
// its `kid` without having to understand it, and its public half is read only by the
// Factory, which asks for the marker and the audience of its own client.
//
// The key signs a runner's access token and nothing else; a token it signed that
// carries no marker does not verify here, and a marker signed by another key does not
// either (parseToken). It is not the credential's key: the credential is the
// assertion an application signs with its own cert, so replacing the runner key ends
// the access tokens it signed (at most runnerAccessTTL) and no credential.
//
// How the key reaches the mount is the deployment's business, as the delegation key's
// is: declare cert-runner (owner admin, scope "runner") and mount its PEM named
// cert-runner in the directory $IAM_SIGNING_KEYS names; docs/iam-only.md in the
// Factory's repository names the KMS path it is drawn from.

// runnerKeyNotMounted is what the exchange and the key address answer while this
// process holds no runner key: 503, because the fault is the deployment's and passes
// when the key is mounted.
const runnerKeyNotMounted = "runner key not mounted"

// runnerCerts is every runner key this IAM holds the row for. The newest signs and all
// of them verify, so a rotation adds a key before it signs and keeps the old one until
// the tokens it signed have expired.
func runnerCerts(ctx context.Context, db orm.DB) ([]*schema.Cert, error) {
	return unpublishedCerts(ctx, db, (*schema.Cert).Runs)
}

// runnerSigner signs with the newest runner key the deployment mounted. None mounted
// is ErrNoSigningCert: a runner's token is refused rather than signed under a key the
// public JWKS carries.
func runnerSigner(ctx context.Context, db orm.DB, issuer string) (*Signer, error) {
	certs, err := runnerCerts(ctx, db)
	if err != nil {
		return nil, err
	}
	s, err := newestSigner(certs, issuer)
	if err != nil {
		return nil, err
	}
	s.runs = true
	return s, nil
}

// RunnerReady is the boot question for runner credentials: when IAM_RUNNER_APPS names
// a client, this process signs runners' tokens, so a runner key must be mounted HERE.
// nil when runner credentials are off or the key is there; otherwise an error naming
// the certificate it lacks and the directory its PEM goes in.
//
// It takes down runner credentials, never identity: the exchange answers 503 until the
// key is mounted and nothing else is touched (server.RequireSigning reports it).
func RunnerReady(ctx context.Context, db orm.DB) error {
	if strings.TrimSpace(os.Getenv(envRunnerApps)) == "" {
		return nil
	}
	certs, err := runnerCerts(ctx, db)
	if err != nil {
		return fmt.Errorf("runner key: %w", err)
	}
	var keyless []string
	for _, c := range certs {
		if c.PrivateKey != "" {
			return nil
		}
		keyless = append(keyless, c.Name)
	}
	if len(keyless) == 0 {
		return fmt.Errorf("runner key: %s is set and no certificate is declared with scope %q — "+
			"declare cert-runner (owner admin, scope %q) and mount its PEM as cert-runner in the directory $%s names",
			envRunnerApps, schema.CertRunner, schema.CertRunner, keyring.EnvDir)
	}
	return fmt.Errorf("runner key: %s is set and no key is mounted for %s — "+
		"mount its PEM, named %s, in the directory $%s names",
		envRunnerApps, strings.Join(keyless, ", "), keyless[0], keyring.EnvDir)
}

// runnerKeysHandler serves the public half of every runner key as a JWKS, to anyone.
//
// A public key is no secret; what a published key endangers is the verifier that
// trusts it, and the only one pointed here is the Factory, which also demands the
// marker. It is a document of its own because the Factory fetches it as it fetches a
// JWKS, with a plain read, and its refusal to sit beside the keys every other verifier
// trusts is the whole point. Held for as long as the JWKS is, so a key that arrives
// late is one nothing has signed with.
func runnerKeysHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		certs, err := runnerCerts(c.Context(), db)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		keys := make([]any, 0, len(certs))
		for _, cert := range certs {
			if jwk, err := certToJWK(cert); err == nil {
				keys = append(keys, jwk)
			}
		}
		if len(keys) == 0 {
			c.SetHeader("Cache-Control", "no-store")
			return tokenError(c, 503, "temporarily_unavailable", runnerKeyNotMounted)
		}
		c.SetHeader("Cache-Control", "public, max-age="+strconv.Itoa(int(jwksTTL/time.Second)))
		return c.JSON(200, map[string]any{"keys": keys})
	}
}
