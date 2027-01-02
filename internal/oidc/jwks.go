// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The JSON Web Key Set: the public half of every active signing Cert, so relying
// parties verify the tokens iam issues. This is the load-bearing interop
// surface — the live hanzo.id JWKS publishes one RSA (RS256) key per Cert, keyed
// by `kid` = the Cert name, and every existing verifier reads it. Keys are
// deduplicated by kid and ordered stably; the response carries a strong ETag and
// a 60s cache, matching live.

// signingAlgs is the set of JOSE algorithms iam publishes signing keys for.
// A Cert whose CryptoAlgorithm is outside this set (e.g. an ACME/SSL TLS cert)
// is not a token-signing key and is excluded from the JWKS.
var signingAlgs = map[string]bool{
	"RS256":   true,
	"RS512":   true,
	"MLDSA65": true,
}

// IsJWKSPath reports whether p is one of the canonical platform JWKS endpoints.
func IsJWKSPath(p string) bool {
	switch strings.TrimRight(p, "/") {
	case PathJWKS, PathJWKSJSONV1, PathJWKSRoot, PathJWKSJSON:
		return true
	default:
		return false
	}
}

// jwksSource holds the published key set once and serves it at every address the set
// is mounted on, so the aliases of one document cannot disagree about which keys exist.
type jwksSource struct {
	db  orm.DB
	set keySet
}

// serve publishes the public keys that verify the tokens issued here — the
// one URL you point a service at so it can check a token itself, offline, without
// calling back and without holding any secret of ours.
//
// Keys appear here before they start signing and stay after they stop, so a
// rotation never leaves a live token unverifiable. Nothing private is ever
// published.
func (s *jwksSource) serve(c *zip.Ctx) error {
	body, etag, err := s.set.cached(c.Context(), func(ctx context.Context) ([]byte, string, error) {
		return publish(ctx, s.db)
	})
	if err != nil {
		return keysUnread(c, err)
	}
	c.SetHeader("Cache-Control", "public, max-age="+strconv.Itoa(int(jwksTTL/time.Second)))
	c.SetHeader("ETag", etag)
	if etagMatches(c.Header("If-None-Match"), etag) {
		return c.NoContent(304)
	}
	c.SetHeader("Content-Type", "application/json")
	return c.Bytes(200, body)
}

// jwksTTL is how long a published key set stands before it is read again. It is the
// same number the response advertises, so the server keeps what it asks callers to
// keep rather than telling them to cache and re-deriving on every request itself.
//
// Staleness is already the contract: keys appear here before they sign and stay after
// they stop, so a key that arrives up to a TTL late is a key nothing has signed with.
const (
	jwksTTL            = 60 * time.Second
	jwksRefreshLead    = 15 * time.Second
	jwksRefreshTimeout = 10 * time.Second
)

type jwksSnapshot struct {
	body []byte
	etag string
	at   time.Time
	gen  uint64
}

// keySet is the published key set, held between reads.
//
// Verifying a token requires these keys, so a relying party fetches them, and reading
// the store on every fetch puts the store's latency in front of EVERY authenticated
// request in the estate — one slow store makes the whole fleet's auth slow, for a
// document of nine public keys that changes when a certificate is rotated.
//
// The last good set also outlives a failed read. A key set that changes on rotation is
// not information that expires with a database connection, and 500ing here does not
// degrade one endpoint: it stops every service that verifies a token offline.
type keySet struct {
	snap       atomic.Pointer[jwksSnapshot]
	refreshing atomic.Bool
	lastFailNs atomic.Int64 // unix nanos of last failed refresh; 0 when healthy

	mu     sync.Mutex
	body   []byte
	etag   string
	at     time.Time // when the held set was read
	failed time.Time // when a read last failed; zero once one succeeds
	err    error     // the last failed read's
	gen    uint64    // keyring.ProviderGeneration when body/failed was recorded
}

// jwksRetry is how often a store that is failing is asked again while a good set is
// still held. The read happens under the lock — deliberately, so a hundred callers
// arriving at once cause ONE read rather than a hundred — and the same lock is what
// makes a failing store expensive: without a floor here every request would queue
// behind its own attempt, which is slower than the per-request read this replaced.
const jwksRetry = 5 * time.Second

// keysUnread answers a key set that could not be made: 503 when the store did not
// answer, so that a verifier asks again.
func keysUnread(c *zip.Ctx, err error) error {
	if IsUnanswered(err) {
		return unanswered(c)
	}
	return c.JSON(500, map[string]string{"error": "server_error"})
}

// cached serves the published key set on a lock-free atomic hot path with
// stale-while-revalidate: when a valid snapshot for the current KeyProvider
// generation exists, callers never block on a store read — if the snapshot is
// within jwksRefreshLead of jwksTTL (or past jwksTTL), at most one background
// goroutine refreshes it with a detached timeout context while callers receive
// the valid snapshot immediately. Cold starts and KeyProvider generation swaps
// fall through to current() so the first set and provider transitions are
// immediate and singleflight-serialized.
func (k *keySet) cached(ctx context.Context, refresh func(context.Context) ([]byte, string, error)) ([]byte, string, error) {
	gen := keyring.ProviderGeneration()
	if snap := k.snap.Load(); snap != nil && snap.gen == gen {
		if time.Since(snap.at) >= jwksTTL-jwksRefreshLead {
			k.refreshAsync(gen, refresh)
		}
		return snap.body, snap.etag, nil
	}
	return k.current(func() ([]byte, string, error) {
		return refresh(ctx)
	})
}

func (k *keySet) refreshAsync(gen uint64, refresh func(context.Context) ([]byte, string, error)) {
	if lastFail := k.lastFailNs.Load(); lastFail != 0 && time.Since(time.Unix(0, lastFail)) < jwksRetry {
		return
	}
	if !k.refreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer k.refreshing.Store(false)
		bgCtx, cancel := context.WithTimeout(context.Background(), jwksRefreshTimeout)
		defer cancel()
		body, etag, err := refresh(bgCtx)
		now := time.Now()
		if err != nil {
			k.lastFailNs.Store(now.UnixNano())
			k.mu.Lock()
			if k.gen == gen {
				k.failed, k.err = now, err
			}
			k.mu.Unlock()
			return
		}
		if keyring.ProviderGeneration() != gen {
			return
		}
		k.lastFailNs.Store(0)
		k.mu.Lock()
		if keyring.ProviderGeneration() == gen {
			k.body, k.etag, k.at, k.failed, k.err, k.gen = body, etag, now, time.Time{}, nil, gen
			k.snap.Store(&jwksSnapshot{body: body, etag: etag, at: now, gen: gen})
		}
		k.mu.Unlock()
	}()
}

// current returns the held set, calling read only when nothing is held, the TTL
// has passed, or the installed KeyProvider generation changed.
func (k *keySet) current(read func() ([]byte, string, error)) ([]byte, string, error) {
	asked := time.Now()
	gen := keyring.ProviderGeneration()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gen != gen {
		k.body, k.etag, k.at, k.failed, k.err, k.gen = nil, "", time.Time{}, time.Time{}, nil, gen
		k.snap.Store(nil)
		k.lastFailNs.Store(0)
	}
	if k.body != nil && time.Since(k.at) < jwksTTL {
		return k.body, k.etag, nil
	}
	if k.body != nil && !k.failed.IsZero() && time.Since(k.failed) < jwksRetry {
		return k.body, k.etag, nil // asked recently and it did not answer; the held set still verifies
	}
	// With nothing held, the callers that waited behind a failed read take its
	// error rather than each waiting out a read of their own.
	if k.body == nil && k.err != nil && time.Since(k.failed) < jwksRetry && k.failed.After(asked) {
		return nil, "", k.err
	}
	body, etag, err := read()
	if err != nil {
		now := time.Now()
		k.failed, k.err = now, err
		k.lastFailNs.Store(now.UnixNano())
		if k.body != nil {
			return k.body, k.etag, nil // the keys we already published still verify
		}
		return nil, "", err
	}
	now := time.Now()
	k.body, k.etag, k.at, k.failed, k.err, k.gen = body, etag, now, time.Time{}, nil, gen
	k.lastFailNs.Store(0)
	k.snap.Store(&jwksSnapshot{body: body, etag: etag, at: now, gen: gen})
	return body, etag, nil
}

// publish reads the active platform signing keys and encodes them as a JWKS
// document with its ETag. When a KeyProvider is installed, keys come directly
// from it with zero SQL queries (works even when db is nil).
func publish(ctx context.Context, db orm.DB) ([]byte, string, error) {
	if kp := keyring.Provider(); kp != nil {
		pubKeys, err := kp.PublicKeys(ctx)
		if err != nil {
			return nil, "", Unanswered("signing keys", err)
		}
		sorted := slices.Clone(pubKeys)
		slices.SortFunc(sorted, func(a, b keyring.PublicKey) int {
			return cmp.Compare(a.Kid, b.Kid)
		})
		keys := make([]any, 0, len(sorted))
		seen := make(map[string]bool, len(sorted))
		for _, pk := range sorted {
			if pk.Kid == "" || seen[pk.Kid] {
				continue
			}
			jwk, err := providerPublicKeyToJWK(pk)
			if err != nil {
				continue
			}
			seen[pk.Kid] = true
			keys = append(keys, jwk)
		}
		return marshalJWKS(keys)
	}
	if db == nil {
		return nil, "", Unanswered("certs", errors.New("no identity store open"))
	}
	certs, err := store.ListCerts(ctx, db)
	if err != nil {
		return nil, "", Unanswered("certs", err)
	}
	keys := make([]any, 0, len(certs))
	seen := make(map[string]bool, len(certs))
	for _, cert := range certs {
		if !isSigningCert(cert) || seen[cert.Name] {
			continue
		}
		jwk, err := certToJWK(cert)
		if err != nil {
			continue // a cert we cannot encode never fails the whole set
		}
		seen[cert.Name] = true
		keys = append(keys, jwk)
	}
	return marshalJWKS(keys)
}

func marshalJWKS(keys []any) ([]byte, string, error) {
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(body)
	return body, `"` + hex.EncodeToString(sum[:16]) + `"`, nil
}

// Publishes reports whether the JWKS serves a key for this Cert: the reserved-
// owner, algorithm and material checks, AND the encode actually succeeding.
//
// It is the ONE decision, asked here by the document and by the boot check
// (server.RequireSigning), so the set of `kid`s a process advertises is exactly
// the set it is required to be able to sign under. A row whose material cannot be
// encoded — a certificate field that is not a certificate — publishes nothing and
// is therefore required for nothing, which keeps a broken row from deciding
// whether the service starts.
func Publishes(cert *schema.Cert) bool {
	if !isSigningCert(cert) {
		return false
	}
	_, err := certToJWK(cert)
	return err == nil
}

// isSigningCert reports whether a Cert is a token-signing key that belongs in the
// JWKS: it must be owned by a reserved platform org (so a tenant cannot publish a
// key under a colliding kid), carry key material and a recognized signing
// algorithm, and not be a TLS/SSL certificate.
func isSigningCert(cert *schema.Cert) bool {
	if cert == nil || cert.Name == "" {
		return false
	}
	if !policy.IsSigningOwner(cert.Owner) {
		return false
	}
	if cert.PrivateKey == "" && cert.Certificate == "" {
		return false
	}
	if strings.EqualFold(cert.Type, "SSL") {
		return false
	}
	// The delegation key is never published (schema.CertDelegation): a verifier
	// that does not know what a delegated token is must not hold its key.
	if cert.Delegates() {
		return false
	}
	// An organization's own cert is published in that organization's key set
	// (tenant.go), never in this one, whatever owner its row sits under.
	if cert.Tenant() {
		return false
	}
	return isAllowedSigningAlg(cert)
}
