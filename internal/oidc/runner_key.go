// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"cmp"
	"context"
	"errors"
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
// signs only once it has been published for runnerKeyAge, which is longer than the
// Factory trusts the key set it holds (5 minutes) and the one it cannot read again (5
// minutes more): the Factory reads the set every few minutes and when a token names a key
// it lacks, so a token under a new key never arrives where the key is not yet read. The key
// set is served uncached, so that a reader that asks gets the keys that exist now. The
// first key a deployment declares waits the same time: a key that has not been published
// long enough signs nothing. The age counts from the row's creation stamp, which is when
// its certificate first appeared in the key set, so a runner key is published from the
// certificate its row holds and declares both, and a new key is a new name, never a swap
// in place: a key mounted in place of the one its certificate holds is refused at boot
// (server.RequireSigning, SigningHalvesAgree), and a certificate edited in a row is a
// publication the stamp does not date.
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
// types the Factory reads a runner key set as: a runner key of another type (ML-DSA) is
// named at boot (RunnerReady) and never signs, rather than signed with and never verified.

// runnerKeyAge is how long a runner key is published before it signs: the Factory's trust in a
// set it has read (5 minutes) and in one it cannot read again (5 minutes more), and five minutes
// of margin. The Factory states the same fifteen minutes in services/auth/runnerkeys.go, and a
// change to either is a change to both.
const runnerKeyAge = 15 * time.Minute

// runnerKeyNotMounted is what the exchange and the key address answer while this
// process holds no runner key: 503, because the fault is the deployment's and passes
// when the key is mounted.
const runnerKeyNotMounted = "runner key not mounted"

// runnerKeyAging is what the exchange answers while a runner key is mounted and none has been
// published for runnerKeyAge: 503, because it passes with the time.
const runnerKeyAging = "runner key not yet published long enough to sign"

// errRunnerKeyAging is runnerSigner's answer while every mounted runner key is too new to sign.
var errRunnerKeyAging = errors.New("runner key: none published long enough to sign")

// runnerCerts is every runner key this IAM holds the row for. The newest of those published
// for runnerKeyAge signs and all of them verify, so a rotation adds a key before it signs and
// keeps the old one until the tokens it signed have expired.
func runnerCerts(ctx context.Context, db orm.DB) ([]*schema.Cert, error) {
	certs, err := unpublishedCerts(ctx, db, (*schema.Cert).Runs)
	return slices.DeleteFunc(certs, func(c *schema.Cert) bool { return runnerKeyFault(c) != nil }), err
}

// runnerKeyFault is why a runner cert declared as c is no runner key, or nil. A cert with a
// fault is ignored (neither published nor signing) and RunnerReady names it at boot.
func runnerKeyFault(c *schema.Cert) error {
	switch {
	case !runnerKeyAlg(c.CryptoAlgorithm):
		return fmt.Errorf("%s is %q, and the Factory reads RSA and EC keys only: declare it with one of RS256, RS512, ES256, ES384 or ES512", c.Name, c.CryptoAlgorithm)
	case c.Certificate == "":
		return fmt.Errorf("%s declares no certificate: a runner key is published from the certificate its row holds, "+
			"so declare it with its certificate; a new key is a new name, never a swap in place", c.Name)
	}
	if _, ok := runnerCreated(c); !ok {
		return fmt.Errorf("%s has no creation time (createdTime, RFC 3339), so it would never have been published long enough to sign: "+
			"declare it with one, or declare the key again under a new name", c.Name)
	}
	return nil
}

// runnerCreated is when a runner key's row was created: the moment its age counts from.
func runnerCreated(c *schema.Cert) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, c.CreatedTime)
	return at, err == nil
}

// runnerSigner signs with the newest runner key that has been published for runnerKeyAge. None
// mounted is ErrNoSigningCert, and none old enough is errRunnerKeyAging: a runner's token is
// refused rather than signed under a key the public JWKS carries, or under one the Factory may
// not have read yet.
func runnerSigner(ctx context.Context, db orm.DB, issuer string) (*Signer, error) {
	certs, err := runnerCerts(ctx, db)
	if err != nil {
		return nil, err
	}
	cert := signingRunnerCert(certs, nowFunc())
	if cert == nil {
		if slices.ContainsFunc(certs, func(c *schema.Cert) bool { return c.PrivateKey != "" }) {
			return nil, errRunnerKeyAging
		}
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
// was declared at least runnerKeyAge ago. A key too new to have been read everywhere signs
// nothing, so nil when none is old enough; a key whose creation time is not a time is as new
// as now, so it never signs.
func signingRunnerCert(certs []*schema.Cert, now time.Time) *schema.Cert {
	created := func(c *schema.Cert) time.Time {
		if at, ok := runnerCreated(c); ok {
			return at
		}
		return now
	}
	var held []*schema.Cert
	for _, c := range certs {
		if c.PrivateKey != "" && !created(c).After(now.Add(-runnerKeyAge)) {
			held = append(held, c)
		}
	}
	// newest first, a name deciding a tie, so every replica chooses alike
	slices.SortFunc(held, func(a, b *schema.Cert) int {
		return cmp.Or(created(b).Compare(created(a)), strings.Compare(b.Name, a.Name))
	})
	if len(held) == 0 {
		return nil
	}
	return held[0]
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
	// A runner cert that is no runner key (a type the Factory cannot read, no certificate to
	// publish, no creation time to age from) is ignored, and would be ignored quietly: it is
	// said at boot, by name.
	declared, err := store.ListCerts(ctx, db)
	if err != nil {
		return fmt.Errorf("runner key: %w", err)
	}
	for _, c := range declared {
		if !c.Runs() || !policy.IsSigningOwner(c.Owner) || strings.EqualFold(c.Type, "SSL") {
			continue
		}
		if err := runnerKeyFault(c); err != nil {
			return fmt.Errorf("runner key: %w", err)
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
