// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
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
// A key is declared before it is used. It is published the moment it is declared and
// signs only once it has been published for runnerKeyAge, which is longer than any reader
// holds the key set: the Factory reads it again when a token names a key it lacks and every
// few minutes, and a generic cache holds it for jwksTTL. So a token under a new key never
// arrives where the key is not yet read, and the key set is served uncached so that a
// reader that asks gets the keys that exist now.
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
// Factory's repository names the KMS path it is drawn from. The key is RSA or EC, the
// types the Factory's verifier (hanzoai/authz/edge) reads: a runner key of another type
// (ML-DSA) is refused at boot (RunnerReady) rather than signed with and never verified.

// runnerKeyAge is how long a runner key is published before it signs: jwksTTL, the longest
// a reader that holds the key set without being asked again holds it, and five minutes more.
const runnerKeyAge = jwksTTL + 5*time.Minute

// runnerKeyNotMounted is what the exchange and the key address answer while this
// process holds no runner key: 503, because the fault is the deployment's and passes
// when the key is mounted.
const runnerKeyNotMounted = "runner key not mounted"

// runnerCerts is every runner key this IAM holds the row for. The newest signs and all
// of them verify, so a rotation adds a key before it signs and keeps the old one until
// the tokens it signed have expired.
func runnerCerts(ctx context.Context, db orm.DB) ([]*schema.Cert, error) {
	certs, err := unpublishedCerts(ctx, db, (*schema.Cert).Runs)
	return slices.DeleteFunc(certs, func(c *schema.Cert) bool { return !runnerKeyAlg(c.CryptoAlgorithm) }), err
}

// runnerSigner signs with the newest runner key that has been published for runnerKeyAge,
// or, while none has (the first key a deployment declares, or a rotation under way), with
// the oldest key mounted, so a deployment with one key signs with it at once and a second
// key signs only after it has aged. None mounted is ErrNoSigningCert: a runner's token is
// refused rather than signed under a key the public JWKS carries.
func runnerSigner(ctx context.Context, db orm.DB, issuer string) (*Signer, error) {
	certs, err := runnerCerts(ctx, db)
	if err != nil {
		return nil, err
	}
	cert := signingRunnerCert(certs, nowFunc())
	if cert == nil {
		return nil, ErrNoSigningCert
	}
	s, err := NewSignerFromCert(cert, nil, issuer)
	if err != nil {
		return nil, err
	}
	s.runs = true
	return s, nil
}

// signingRunnerCert is the key of certs that signs at now: the newest that holds a key and
// was declared at least runnerKeyAge ago, else the oldest that holds one. A key whose
// creation time is not a time is as new as now, so it is never preferred to a key that is
// known to have aged. Nil when none holds a key.
func signingRunnerCert(certs []*schema.Cert, now time.Time) *schema.Cert {
	created := func(c *schema.Cert) time.Time {
		at, err := time.Parse(time.RFC3339, c.CreatedTime)
		if err != nil {
			return now
		}
		return at
	}
	var held []*schema.Cert
	for _, c := range certs {
		if c.PrivateKey != "" {
			held = append(held, c)
		}
	}
	// newest first, a name deciding a tie, so every replica chooses alike
	slices.SortFunc(held, func(a, b *schema.Cert) int {
		return cmp.Or(created(b).Compare(created(a)), strings.Compare(b.Name, a.Name))
	})
	for _, c := range held {
		if !created(c).After(now.Add(-runnerKeyAge)) {
			return c
		}
	}
	if len(held) == 0 {
		return nil
	}
	return held[len(held)-1]
}

// runnerKeyAlg reports whether a cert declared with algorithm alg may be a runner key: one of
// the algorithms IAM signs with that the Factory's verifier reads, which is every one but
// ML-DSA.
func runnerKeyAlg(alg string) bool {
	alg = strings.ToUpper(strings.ReplaceAll(alg, "-", ""))
	return signingAlgs[alg] && alg != "MLDSA65"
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
	// A runner key of a type the Factory's verifier cannot read would sign tokens that no
	// reader accepts, and would do it quietly: it is said at boot, by name.
	declared, err := store.ListCerts(ctx, db)
	if err != nil {
		return fmt.Errorf("runner key: %w", err)
	}
	for _, c := range declared {
		if c.Runs() && policy.IsSigningOwner(c.Owner) && !strings.EqualFold(c.Type, "SSL") && !runnerKeyAlg(c.CryptoAlgorithm) {
			return fmt.Errorf("runner key: %s is %q, and the Factory's verifier reads RSA and EC keys only: declare it with one of RS256, RS512, ES256, ES384 or ES512", c.Name, c.CryptoAlgorithm)
		}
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
// trusts is the whole point. It is never cached: a key that is declared is read from
// here the first time a reader asks, and signs only after runnerKeyAge.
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
		c.SetHeader("Cache-Control", "no-store")
		return c.JSON(200, map[string]any{"keys": keys})
	}
}
