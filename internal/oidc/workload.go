// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// RFC 7523 — a workload authenticates with the ServiceAccount token its pod
// already carries, and receives the application token client_credentials would
// have given it for a stored secret.
//
// A secret in a pod is a secret in etcd, in whatever manifest names it, and in
// every `kubectl get secret` anyone with read access on the namespace runs. The
// projected ServiceAccount token is none of those: the kubelet mints it for one
// pod, for one audience, with a lifetime measured in hours, and rotates it in
// place. The cluster is already vouching for that pod — this grant reads what the
// cluster says instead of asking the deployment to carry a second credential
// asserting the same thing.
//
// What the assertion PROVES, checked here:
//
//   - it is signed by a key the named cluster publishes in its own JWKS;
//   - `aud` names THIS issuer, so a token the kubelet minted for some other
//     audience cannot be replayed against the token endpoint;
//   - it is inside its own validity window (`exp` required, `nbf` honoured);
//   - `sub` is `system:serviceaccount:<namespace>:<name>`.
//
// What is CONFIGURED, not proved: which cluster issuers are trusted at all
// (IAM_CLUSTER_ISSUERS) and which ServiceAccounts speak, each named
// `<namespace>:<name>` with the org it speaks in (IAM_WORKLOADS). Both are exact
// — no globs, and never a whole namespace — because a ServiceAccount's name is
// chosen by whoever may write its namespace. A namespace-wide entry would let any
// account created there spell any app of that org; naming the account means
// minting an app's token takes that one account, which is the pod the app's own
// chart runs.
//
// The application is DECLARED, never created here, and it declares THIS grant:
// provision.yaml lists urn:ietf:params:oauth:grant-type:jwt-bearer on exactly the
// registrations a pod speaks for, so `<org>-<name>` either names a reviewed
// workload registration or the request is refused. Two declarations, each
// reviewed where it lives: the deployment names the account that speaks, the
// registration says it may be spoken for — client_credentials alone only says the
// app holds a secret. With neither variable set the grant does not exist and the
// endpoint answers unsupported_grant_type.
//
// A GitHub Actions job speaks the same way. GitHub's issuer is one more entry in
// IAM_CLUSTER_ISSUERS, and the job asks it for an ID token whose audience is this
// issuer. That token names the repository the run belongs to, and IAM_REPOSITORIES
// maps the repository to the CI application it speaks for. A pipeline then logs
// in to KMS with no stored secret: the credential is the run itself, minted per
// job by GitHub and good for minutes.

const (
	// grantTypeAssertion is RFC 7523 §2.1's grant type — the assertion IS the
	// authentication, so no client secret travels with it.
	grantTypeAssertion = "urn:ietf:params:oauth:grant-type:jwt-bearer"

	// saSubject is the prefix Kubernetes puts on every ServiceAccount subject.
	saSubject = "system:serviceaccount:"

	envClusters     = "IAM_CLUSTER_ISSUERS"
	envWorkloads    = "IAM_WORKLOADS"
	envRepositories = "IAM_REPOSITORIES"

	// githubIssuer is the `iss` of every GitHub Actions ID token. An assertion
	// from it names a repository, never a service account, so it is read by
	// repository and nothing else.
	githubIssuer = "https://token.actions.githubusercontent.com"

	// assertionLeeway tolerates small clock skew (nbf/exp) between an external
	// issuer such as GitHub Actions OIDC and this IAM node.
	assertionLeeway = 30 * time.Second

	// signingMaxTTL is the hard server-side lifetime ceiling for signing and
	// high-assurance workload tokens (5 minutes = 300 seconds).
	signingMaxTTL = 5 * time.Minute

	// workloadJTIPrefix namespaces single-use assertion replay records inside the
	// login_challenges table so they never collide with human MFA challenges.
	workloadJTIPrefix        = "wl-jti-"
	workloadJTIPurgeBatch    = 50
	workloadJTISweepInterval = 60
)

// forbiddenSigningEvents are GitHub Actions trigger events that run untrusted
// pull-request or external-contributor code and are unconditionally forbidden on
// signing / high-assurance workload mappings, both at config load and at runtime.
var forbiddenSigningEvents = []string{
	"pull_request",
	"pull_request_target",
	"pull_request_review",
	"pull_request_review_comment",
	"issue_comment",
	"fork",
}

// assertionClaims is what an assertion states: the registered claims every
// issuer sets, and the repository/workflow claims GitHub adds to an Actions ID
// token.
type assertionClaims struct {
	verifiedAlgorithm   string                // assigned by verifyAssertion only
	Factory             *fr.ProjectionBinding `json:"hanzo_factory_workload,omitempty"`
	FactoryPush         *fr.PushCandidate     `json:"hanzo_factory_push,omitempty"`
	FactoryChecksSource *fr.ChecksSnapshot    `json:"hanzo_factory_checks_source,omitempty"`
	jwt.RegisteredClaims
	RepositoryOwner   string `json:"repository_owner"`
	RepositoryOwnerID string `json:"repository_owner_id"`
	Repository        string `json:"repository"`
	RepositoryID      string `json:"repository_id"`
	Ref               string `json:"ref"`
	RefProtected      string `json:"ref_protected"`
	SHA               string `json:"sha"`
	EventName         string `json:"event_name"`
	Environment       string `json:"environment"`
	JobWorkflowRef    string `json:"job_workflow_ref"`
	JobWorkflowSHA    string `json:"job_workflow_sha"`
	WorkflowRef       string `json:"workflow_ref"`
	WorkflowSHA       string `json:"workflow_sha"`
}

// clusterAlgs is the closed set of asymmetric JWS algorithms an inbound
// external workload assertion may be signed under (external-protocol adapter
// boundary). MLDSA65 is supported first for PQ-capable workload issuers, while
// RS256..ES512 remain strictly for upstream external issuers (Kubernetes
// kube-apiserver ServiceAccount tokens and GitHub Actions OIDC assertions)
// which do not yet emit ML-DSA-65. Isolated from IAM's own PQ-default
// CryptoPolicy: minted workload access tokens still follow CryptoPolicy
// (strict MLDSA65 by default). alg:none and every HMAC family are absent.
var clusterAlgs = []string{algMLDSA65, policy.AlgMLDSA65, "RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}

// workloadGrant handles grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer.
func workloadGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	// 1) Config. Unconfigured is not a refusal — it is a grant this deployment
	//    does not offer, which is what unsupported_grant_type says. A config that
	//    is present but unreadable is a different thing and says so: silently
	//    behaving as if nothing were configured would turn one bad JSON character
	//    into every workload in the fleet failing to authenticate, with nothing
	//    naming the reason.
	set, err := clusters()
	if err != nil {
		return tokenError(c, 500, "server_error", err.Error())
	}
	orgs, err := workloads()
	if err != nil {
		return tokenError(c, 500, "server_error", err.Error())
	}
	repos, err := repositories()
	if err != nil {
		return tokenError(c, 500, "server_error", err.Error())
	}
	if len(set) == 0 && len(orgs) == 0 && len(repos) == 0 {
		return tokenError(c, 400, "unsupported_grant_type", "unsupported grant_type")
	}

	// 2) The assertion (RFC 7523 §2.1, required) is the whole credential.
	assertion := param(c, "assertion")
	if assertion == "" {
		return tokenError(c, 400, "invalid_request", "assertion is required")
	}
	iss, err := tokenIssuer(c)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	audiences := assertionAudiences(iss)
	ghAudiences := repositoryAudiences(audiences, repos)
	claims, err := verifyAssertion(assertion, audiences, ghAudiences, set)
	if err != nil {
		logAssertionFailure(err)
		return tokenError(c, 400, "invalid_grant", "the assertion is invalid or expired")
	}

	// 3) Identity. The configuration names this exact account and the org it
	//    speaks in, and the account's name is the app's; together they ARE the
	//    clientId provision.yaml derives, so a workload can only ever reach the
	//    registration configured for it — and the same name in another namespace
	//    is another account, which reaches nothing. A GitHub run is named by its
	//    repository instead (repositoryApp), and reaches the one CI application
	//    configured for it.
	var org, clientID string
	var matchedRepo *repository
	if normalizeIssuer(claims.Issuer) == githubIssuer {
		matchedRepo, org, clientID, err = repositoryApp(claims, repos)
		if err != nil {
			slog.Warn("iam: workload repository unauthorized",
				"iss", normalizeIssuer(claims.Issuer),
				"repository", claims.Repository,
				"repository_id", claims.RepositoryID,
				"repository_owner", claims.RepositoryOwner,
				"repository_owner_id", claims.RepositoryOwnerID,
				"ref", claims.Ref,
				"event_name", claims.EventName,
				"environment", claims.Environment,
				"job_workflow_ref", claims.JobWorkflowRef,
				"err", err,
			)
			return tokenError(c, 403, "unauthorized_client", err.Error())
		}
		if audErr := verifyRepositoryAudience(claims, matchedRepo, iss, audiences); audErr != nil {
			logAssertionFailure(audErr)
			return tokenError(c, 400, "invalid_grant", "the assertion audience is invalid")
		}
	} else {
		namespace, account := serviceAccount(claims.Subject)
		if namespace == "" {
			return tokenError(c, 400, "invalid_grant", "the assertion does not name a service account")
		}
		org = orgs[namespace+":"+account]
		if org == "" {
			return tokenError(c, 403, "unauthorized_client", "no organization is configured for the service account "+namespace+":"+account)
		}
		clientID = org + "-" + account
	}
	app, err := store.GetApplicationByClientId(ctx, db, clientID)
	if err != nil {
		return tokenUnread(c, "client", err)
	}
	// The application must ALREADY exist, belong to the org the account is
	// configured in, and declare BOTH grants in play: jwt-bearer, which says a pod may speak
	// for it, and client_credentials, whose token it is about to be handed. Never
	// auto-created: a registration that appears because a pod asked for one is a
	// registration nobody reviewed. The org check is what keeps the mapping
	// honest — a clientId is a globally unique STRING, so `zoo-pkg` registered
	// under some other org would otherwise let a zoo account mint that org's
	// token. The jwt-bearer check is what keeps the REGISTRATION honest: an account
	// configured to speak reaches only an app that agreed to be spoken for.
	if !declaredWorkload(app, org) {
		return tokenError(c, 403, "unauthorized_client", clientID+" is not a declared workload application")
	}

	// 4) Mint what client_credentials would mint for this application — same
	//    signer, same claims, azp = the app — and record who obtained it.
	scope, err := machineScope(app, param(c, "scope"))
	if err != nil {
		return tokenError(c, 400, "invalid_scope", err.Error())
	}
	// The private exchange binds these scopes to an authenticated peer and
	// an atomic challenge. An ordinary assertion grant supplies neither.
	if privateReleaseScope(scope) {
		return tokenError(c, 403, "unauthorized_client", "dedicated workload grant refused")
	}
	ttl, ttlStatus, ttlCode, ttlErr := resolveWorkloadTTL(app, matchedRepo, claims, requestedLifetime(c), now)
	if ttlErr != nil {
		if ttlCode == "invalid_grant" {
			logAssertionFailure(&assertionFailure{
				reason: "assertion_lifetime_exceeded",
				iss:    normalizeIssuer(claims.Issuer),
				err:    ttlErr,
			})
		}
		return tokenError(c, ttlStatus, ttlCode, ttlErr.Error())
	}
	// What the token is signed from is read before the assertion is spent.
	m, err := readMachine(ctx, db, c, app, iss)
	if err != nil {
		return mintError(c, err)
	}
	if protectedRelease(app, scope) {
		if m.signer.alg != algMLDSA65 || !releaseWorkload(app, scope, resourceOf(c), iss, claims, set[claims.Issuer], m.releaseMember) {
			return tokenError(c, 403, "unauthorized_client", "dedicated workload grant refused")
		}
		// Never extend an expiring assertion or let a nonpositive lifetime
		// select the ordinary application default in machine.token.
		ttl = min(ttl, signingMaxTTL, claims.ExpiresAt.Time.Sub(now).Truncate(time.Second))
		if ttl <= 0 {
			return tokenError(c, 400, "invalid_grant", "workload assertion expired")
		}
	}
	// Single-use jti replay protection for signing / high-assurance mappings
	// (and any mapping that opts into require_single_use). Runs atomically right
	// before minting so concurrent duplicate exchanges produce at most one token.
	if matchedRepo != nil && (matchedRepo.Signing || matchedRepo.RequireSingleUse) {
		jtiExp := claims.ExpiresAt.Time.Add(assertionLeeway)
		if err := claimWorkloadJTI(ctx, db, claims.Issuer, claims.ID, claims.Subject, jtiExp, now); err != nil {
			switch {
			case errors.Is(err, errMissingJTI):
				logAssertionFailure(&assertionFailure{
					reason: "missing_jti",
					iss:    normalizeIssuer(claims.Issuer),
					err:    err,
				})
				return tokenError(c, 400, "invalid_grant", err.Error())
			case errors.Is(err, errAssertionReplayed):
				logAssertionFailure(&assertionFailure{
					reason: "jti_replay",
					iss:    normalizeIssuer(claims.Issuer),
					err:    err,
				})
				return tokenError(c, 400, "invalid_grant", err.Error())
			default:
				return tokenUnread(c, "assertion replay record", err)
			}
		}
	}
	resp, err := m.token(ctx, db, app, scope, resourceOf(c), "wl", ttl, now)
	if err != nil {
		return mintError(c, err)
	}
	// The row records the service account that PRESENTED the assertion against the
	// application the credential is FOR, so it is owned by the tenant that may read
	// it — the same shape the exchange grant writes, with the workload standing
	// where the acting client stands there.
	auditMint(ctx, db, c, schema.ActionWorkloadToken, claims.Subject, org+"/"+app.Name)
	return c.JSON(200, resp)
}

func declaredWorkload(app *schema.Application, org string) bool {
	return app != nil && app.Organization == org &&
		appGrants(app, grantTypeAssertion) && appGrants(app, "client_credentials") &&
		!publicTokenEndpointForbidden(app)
}

// serviceAccount splits a Kubernetes subject into the namespace and the account
// it names. Anything else — a human's subject, a node's, a truncated one —
// yields empty strings and is refused: this grant speaks for service accounts,
// and a subject it cannot read is not one it may guess at.
func serviceAccount(sub string) (namespace, name string) {
	rest, ok := strings.CutPrefix(sub, saSubject)
	if !ok {
		return "", ""
	}
	namespace, name, ok = strings.Cut(rest, ":")
	if !ok || namespace == "" || name == "" || strings.ContainsRune(name, ':') {
		return "", ""
	}
	return namespace, name
}

// assertionFailure captures structured, non-secret diagnostics for a rejected
// workload assertion so operators can tell why verification failed without ever
// logging the raw JWT.
type assertionFailure struct {
	reason            string
	iss               string
	kid               string
	alg               string
	aud               []string
	expectedAudiences []string
	skewSeconds       *int64
	err               error
}

func (f *assertionFailure) Error() string {
	if f.err != nil {
		return f.err.Error()
	}
	return f.reason
}

func (f *assertionFailure) Unwrap() error { return f.err }

var (
	errUnconfiguredIssuer = errors.New("workload: issuer is not configured")
	errMissingKid         = errors.New("workload: the assertion carries no kid")
	errMissingJTI         = errors.New("the assertion is missing a required jti claim")
	errAssertionReplayed  = errors.New("the assertion has already been used (jti replay detected)")
)

type jwksFetchError struct{ err error }

func (e *jwksFetchError) Error() string { return e.err.Error() }
func (e *jwksFetchError) Unwrap() error { return e.err }

func logAssertionFailure(err error) {
	var f *assertionFailure
	if !errors.As(err, &f) {
		slog.Warn("iam: workload assertion rejected", "reason", "unknown", "err", err)
		return
	}
	attrs := []any{"reason", f.reason}
	if f.iss != "" {
		attrs = append(attrs, "iss", f.iss)
	}
	if f.kid != "" {
		attrs = append(attrs, "kid", f.kid)
	}
	if f.alg != "" {
		attrs = append(attrs, "alg", f.alg)
	}
	if len(f.aud) > 0 {
		attrs = append(attrs, "aud", f.aud)
	}
	if len(f.expectedAudiences) > 0 {
		attrs = append(attrs, "expected_audiences", f.expectedAudiences)
	}
	if f.skewSeconds != nil {
		attrs = append(attrs, "skew_s", *f.skewSeconds)
	}
	if f.err != nil {
		attrs = append(attrs, "err", f.err.Error())
	}
	slog.Warn("iam: workload assertion rejected", attrs...)
}

func classifyAssertionError(err error, claims *assertionClaims, alg, kid string) *assertionFailure {
	f := &assertionFailure{
		iss: normalizeIssuer(claims.Issuer),
		kid: kid,
		alg: alg,
		err: err,
	}
	var fetchErr *jwksFetchError
	switch {
	case errors.Is(err, errUnconfiguredIssuer):
		f.reason = "unconfigured_issuer"
	case errors.Is(err, errMissingKid):
		f.reason = "missing_kid"
	case errors.Is(err, errNoKey):
		f.reason = "unknown_kid"
	case errors.As(err, &fetchErr):
		f.reason = "jwks_fetch_failed"
	case strings.Contains(err.Error(), "signing method"):
		f.reason = "invalid_alg"
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		f.reason = "invalid_signature"
	case errors.Is(err, jwt.ErrTokenExpired):
		f.reason = "expired"
		if claims.ExpiresAt != nil {
			s := int64(nowFunc().Sub(claims.ExpiresAt.Time).Seconds())
			f.skewSeconds = &s
		}
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		f.reason = "not_valid_yet"
		if claims.NotBefore != nil {
			s := int64(claims.NotBefore.Time.Sub(nowFunc()).Seconds())
			f.skewSeconds = &s
		}
	case errors.Is(err, jwt.ErrSignatureInvalid), errors.Is(err, jwt.ErrTokenUnverifiable):
		if alg != "" && !slices.Contains(clusterAlgs, alg) {
			f.reason = "invalid_alg"
		} else {
			f.reason = "unverifiable"
		}
	default:
		f.reason = "malformed_assertion"
	}
	return f
}

// verifyAssertion checks an assertion against the cluster that issued it and
// returns its validated claims. Fail-closed by construction: the issuer selects
// the key source, so an issuer nobody configured has no keys and therefore no
// verification path at all — there is nothing to relax.
func verifyAssertion(assertion string, audiences, ghAudiences []string, set map[string]*cluster) (*assertionClaims, error) {
	claims, err := verifyAssertionWith(assertion, audiences, ghAudiences, set, clusterAlgs, (*cluster).key)
	// A private, operation-bound projection is never a generic RFC 7523 grant.
	if err == nil && (claims.Factory != nil || claims.FactoryPush != nil || claims.FactoryChecksSource != nil) {
		return nil, errUnconfiguredIssuer
	}
	return claims, err
}

// verifyAssertionWith keeps signature, expiry, issuer and audience checks in
// one place. Private exchanges supply only their pinned public key lookup.
func verifyAssertionWith(assertion string, audiences, ghAudiences []string, set map[string]*cluster, methods []string, lookup func(*cluster, string) (any, error)) (*assertionClaims, error) {
	claims := &assertionClaims{}
	var seenAlg, seenKid string
	key := func(t *jwt.Token) (any, error) {
		seenAlg, _ = t.Header["alg"].(string)
		seenKid, _ = t.Header["kid"].(string)
		// ParseWithClaims decodes the claims before it asks for a key, so `iss` is
		// readable here and is the ONLY thing that chooses where the key comes from.
		iss := normalizeIssuer(claims.Issuer)
		// Factory proofs are consumed only by the release verifier. Even
		// an issuer configured in IAM_CLUSTER_ISSUERS cannot exchange
		// one for a Kubernetes application's general-purpose token.
		if iss == factoryIssuer {
			return nil, errUnconfiguredIssuer
		}
		k := set[iss]
		if k == nil {
			return nil, fmt.Errorf("%w: %q", errUnconfiguredIssuer, claims.Issuer)
		}
		if seenKid == "" {
			return nil, errMissingKid
		}
		pub, err := lookup(k, seenKid)
		if err != nil {
			if errors.Is(err, errNoKey) {
				return nil, err
			}
			return nil, &jwksFetchError{err: err}
		}
		return pub, nil
	}
	if _, err := jwt.ParseWithClaims(assertion, claims, key,
		jwt.WithValidMethods(methods),
		jwt.WithTimeFunc(nowFunc),
		jwt.WithLeeway(assertionLeeway),
		jwt.WithExpirationRequired(),
	); err != nil {
		return nil, classifyAssertionError(err, claims, seenAlg, seenKid)
	}
	allowed := audiences
	if normalizeIssuer(claims.Issuer) == githubIssuer && len(ghAudiences) > 0 {
		allowed = ghAudiences
	}
	// The assertion is for this IAM: its audience is one of the issuers it answers as
	// (or an explicit per-repository GitHub audience, re-checked strictly per mapping).
	if len(claims.Audience) == 0 || !slices.ContainsFunc(claims.Audience, func(a string) bool { return slices.Contains(allowed, normalizeIssuer(a)) }) {
		return nil, &assertionFailure{
			reason:            "invalid_audience",
			iss:               normalizeIssuer(claims.Issuer),
			kid:               seenKid,
			alg:               seenAlg,
			aud:               []string(claims.Audience),
			expectedAudiences: allowed,
			err:               jwt.ErrTokenInvalidAudience,
		}
	}
	claims.verifiedAlgorithm = seenAlg
	return claims, nil
}

// assertionAudiences are the audiences a workload assertion may name: the issuer the
// request was asked of and every accepted issuer (IAM_ACCEPTED_ISSUERS). A pod's projected
// token is rotated by the kubelet, so while the issuer moves some pods still hold the old
// audience. Nothing else about the assertion's verification changes.
func assertionAudiences(iss string) []string {
	out := []string{iss}
	if r := activeResolver.Load(); r != nil {
		for a := range r.accepted {
			if a != iss {
				out = append(out, a)
			}
		}
	}
	return out
}

// cluster is one trusted Kubernetes issuer: where its key set is published, what
// it takes to read it, and the keys read so far.
type cluster struct {
	exactIssuer bool // canonical, unambiguous entry for protected operations
	iss         string
	uri         string
	bearer      string // path to the token that reads the key set; "" where it is public
	client      *http.Client

	mu     sync.Mutex
	keys   map[string]any
	until  time.Time // when the held set goes stale
	reread bool      // an unknown kid already made this set re-read once
}

const (
	// keyLife is how long a key set stands when the issuer states nothing.
	keyLife = 10 * time.Minute
	// keyRetry is how long a held set stands after a read that did not answer,
	// so a failing apiserver costs one attempt rather than one per request.
	keyRetry = 30 * time.Second
	// readLimit and readTimeout bound a JWKS read. A key set is a small document;
	// anything larger is not one.
	readLimit   = 1 << 20
	readTimeout = 10 * time.Second
)

// errNoKey is a kid the issuer does not publish — after a re-read, so a rotation
// the cluster performed without telling anyone is not mistaken for a forgery.
var errNoKey = errors.New("workload: the cluster publishes no such key")

// key returns the verification key for kid, reading the issuer's JWKS when the
// held set cannot answer.
//
// A cluster rotates its signing key on its own schedule, so the first token
// carrying the new kid is what asks for it — the held set is re-read even though
// it has not aged out.
//
// An UNPRODUCTIVE re-read is the one such read a held set gets: a kid nobody
// publishes costs a single read and then nothing, while a rotation that the
// re-read did resolve leaves the set answering as it always did. Without that,
// anyone who can reach the token endpoint has an amplifier pointed at the
// apiserver — a made-up kid per request is a JWKS read per request.
func (k *cluster) key(kid string) (any, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	fresh := k.keys != nil && nowFunc().Before(k.until)
	if fresh {
		if key, ok := k.keys[kid]; ok {
			return key, nil
		}
		if k.reread {
			return nil, errNoKey
		}
	}
	keys, life, err := k.read()
	if err != nil {
		if key, ok := k.keys[kid]; ok {
			k.until = nowFunc().Add(keyRetry) // it did not answer; what we hold still verifies
			return key, nil
		}
		return nil, err
	}
	key, ok := keys[kid]
	k.keys, k.until, k.reread = keys, nowFunc().Add(life), fresh && !ok
	if !ok {
		return nil, errNoKey
	}
	return key, nil
}

// read fetches and decodes the issuer's key set, with the lifetime the response
// asks for.
//
// Some apiservers — k3s among them — refuse an anonymous read of the key set and
// answer 401. IAM then reads it as a client of that cluster too, presenting its
// own ServiceAccount token bound to nothing but
// system:service-account-issuer-discovery: the least authority that can see a
// document whose whole content is public keys.
//
// That token is read from disk at EVERY fetch and never held, because the kubelet
// projecting it rotates it in place — a copy taken at boot is a copy that stops
// working somewhere in the middle of a Tuesday, and the failure would look like a
// cluster that had gone away.
func (k *cluster) read() (map[string]any, time.Duration, error) {
	req, err := http.NewRequest(http.MethodGet, k.uri, nil)
	if err != nil {
		return nil, 0, err
	}
	if k.bearer != "" {
		token, err := os.ReadFile(k.bearer)
		if err != nil {
			return nil, 0, fmt.Errorf("workload: %s: cannot read the discovery token: %w", k.iss, err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("workload: %s answered %d for %s", k.iss, resp.StatusCode, k.uri)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	if err != nil {
		return nil, 0, err
	}
	keys, err := parseKeys(body)
	if err != nil {
		return nil, 0, err
	}
	return keys, lifeOf(resp.Header.Get("Cache-Control")), nil
}

// lifeOf reads the lifetime a Cache-Control header asks for, falling back to
// keyLife. Honouring it keeps the server's idea of freshness the issuer's own;
// a header that asks for nothing cacheable would otherwise mean a read per
// request against the apiserver, which is why "no max-age" lands on the default
// rather than on zero.
func lifeOf(header string) time.Duration {
	for _, part := range strings.Split(header, ",") {
		age, ok := strings.CutPrefix(strings.TrimSpace(part), "max-age=")
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(age); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return keyLife
}

// parseKeys decodes a cluster's key set into verification keys by kid, through
// the SAME JWK decoder the federation leg verifies an external id_token with
// (federation_idp.go). One decoder: a second one would be a second opinion about
// what a published key is, and the weaker of the two would be the one an attacker
// picks.
//
// A key it cannot read is skipped rather than failing the set — an issuer that
// also publishes a key type we do not verify still publishes the ones we do — but
// a set with nothing readable in it is an error, because holding one would mean
// answering errNoKey forever without ever reading again.
func parseKeys(body []byte) (map[string]any, error) {
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	out := make(map[string]any, len(set.Keys))
	for _, k := range set.Keys {
		pub, err := k.publicKey()
		if err != nil || k.Kid == "" {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("workload: the cluster key set carries no readable key")
	}
	return out, nil
}

// trusted holds the cluster set built from IAM_CLUSTER_ISSUERS, rebuilt only when
// the value itself changes. The keys a cluster has read live ON the cluster, so
// the set has to be the same objects from one request to the next — a per-request
// parse would throw the key cache away with the structs that held it.
var trusted struct {
	sync.Mutex
	built bool
	raw   string
	set   map[string]*cluster
	err   error
}

// clusters is the trusted cluster issuers, by issuer. Empty means the grant is
// not offered here; an error means the config is present and unreadable, which
// is a different answer and gets a different one.
func clusters() (map[string]*cluster, error) {
	raw := strings.TrimSpace(os.Getenv(envClusters))
	trusted.Lock()
	defer trusted.Unlock()
	if !trusted.built || raw != trusted.raw {
		set, err := buildClusters(raw)
		trusted.built, trusted.raw, trusted.set, trusted.err = true, raw, set, err
	}
	return trusted.set, trusted.err
}

// buildClusters parses IAM_CLUSTER_ISSUERS:
//
//	{"https://kubernetes.default.svc.cluster.local":
//	   {"jwks_uri":   "https://10.0.0.19:6443/openid/v1/jwks",
//	    "ca_file":    "/etc/iam/cluster-ca.crt",
//	    "bearer_file":"/var/run/secrets/kubernetes.io/serviceaccount/token"}}
//
// ca_file is the certificate that reads the apiserver; bearer_file is optional
// and names the ServiceAccount token to present where the apiserver refuses an
// anonymous read (see cluster.read).
//
// An entry missing its jwks_uri, or naming a CA file that is not a certificate,
// fails the WHOLE set rather than dropping that issuer: a half-built trust set
// looks exactly like a working one until the workloads of the dropped cluster
// start failing to authenticate.
func buildClusters(raw string) (map[string]*cluster, error) {
	if raw == "" {
		return nil, nil
	}
	var doc map[string]struct {
		JWKS   string `json:"jwks_uri"`
		CA     string `json:"ca_file"`
		Bearer string `json:"bearer_file"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", envClusters, err)
	}
	set := make(map[string]*cluster, len(doc))
	for iss, cfg := range doc {
		exact := iss == normalizeIssuer(iss) && set[normalizeIssuer(iss)] == nil
		iss = normalizeIssuer(iss)
		if iss == "" || cfg.JWKS == "" {
			return nil, fmt.Errorf("%s: entry %q states no jwks_uri", envClusters, iss)
		}
		client, err := reader(iss, cfg.CA)
		if err != nil {
			return nil, fmt.Errorf("%s: entry %q: %w", envClusters, iss, err)
		}
		set[iss] = &cluster{exactIssuer: exact, iss: iss, uri: cfg.JWKS, bearer: cfg.Bearer, client: client}
	}
	return set, nil
}

// keyExchange is the TLS 1.3 key exchange an issuer's key set is read over:
// post-quantum only, except for githubIssuer, which serves no post-quantum group
// and is offered X25519 beside the hybrid. The issuer decides it; nothing
// configures it. crypto/tls ranks the hybrid above X25519 whatever the order here.
func keyExchange(iss string) []tls.CurveID {
	if iss == githubIssuer {
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}
	return []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
}

// baseTransport returns a cloned *http.Transport derived from http.DefaultTransport
// when it is one, or a fresh transport with standard defaults when a host (such
// as hanzoai/cloud's gzipFetchTransport) wraps http.DefaultTransport in a custom
// http.RoundTripper.
func baseTransport(curves []tls.CurveID) *http.Transport {
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		tr = def.Clone()
	} else {
		tr = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS13
	tr.TLSClientConfig.MaxVersion = tls.VersionTLS13
	tr.TLSClientConfig.CurvePreferences = curves
	tr.TLSClientConfig.CipherSuites = nil
	return tr
}

// reader builds the client that reads one issuer's key set. The CA is the
// cluster's own: an apiserver serves its key set under a certificate no public
// root signs, so a client carrying only the system pool cannot read it at all.
// An empty ca_file keeps the system pool, for an issuer published behind a
// public CA.
func reader(iss, caFile string) (*http.Client, error) {
	curves := keyExchange(iss)
	transport := baseTransport(curves)
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s carries no certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{
			RootCAs:          pool,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: curves,
		}
	}
	return &http.Client{Transport: transport, Timeout: readTimeout}, nil
}

// workloads reads IAM_WORKLOADS — {"hanzo:pkg":"hanzo","hanzo:chat":"hanzo"} —
// the exact ServiceAccount→org map. Parsed per request rather than held, because
// unlike the cluster set it anchors no cache and a map this size costs less to
// read than to keep in step.
//
// Every key must name ONE account the way a subject does, and every entry an
// org, or the whole map is refused. A bare namespace reads as "every account in
// it", which is exactly what this map exists not to say; matching nothing instead
// would make that mistake look like a deployment where no workload speaks.
func workloads() (map[string]string, error) {
	raw := strings.TrimSpace(os.Getenv(envWorkloads))
	if raw == "" {
		return nil, nil
	}
	var orgs map[string]string
	if err := json.Unmarshal([]byte(raw), &orgs); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", envWorkloads, err)
	}
	for sa, org := range orgs {
		if ns, _ := serviceAccount(saSubject + sa); ns == "" || org == "" {
			return nil, fmt.Errorf("%s: %q must map one service account, named <namespace>:<name>, to an org", envWorkloads, sa)
		}
	}
	return orgs, nil
}

// repository is one IAM_REPOSITORIES entry: the CI application a repository's
// runs speak for, as the org it belongs to and its name in that org, and the id
// of the GitHub account that must own the repository.
//
// When Signing is true (production signing / high-assurance principal), the entry
// is fail-closed: it MUST pin an immutable repository_id, approved workflow
// identities (job_workflow_refs), required deployment environments, an approved
// event_name allowlist free of PR triggers, and protected release refs. At
// runtime, every signing exchange additionally enforces strict single-audience
// verification, valid git commit/workflow SHAs, a hard 5-minute (<=300s) token
// lifetime ceiling, and atomic single-use jti replay rejection.
//
// Optional policy fields are also enforced whenever declared on non-signing
// entries; omitting them preserves backwards compatibility for existing CI
// mappings.
type repository struct {
	Org                 string   `json:"org"`
	App                 string   `json:"app"`
	OwnerID             string   `json:"owner_id"`
	RepositoryID        string   `json:"repository_id,omitempty"`
	Signing             bool     `json:"signing,omitempty"`
	Audience            string   `json:"audience,omitempty"`
	JobWorkflowRefs     []string `json:"job_workflow_refs,omitempty"`
	JobWorkflowSHAs     []string `json:"job_workflow_shas,omitempty"`
	WorkflowRefs        []string `json:"workflow_refs,omitempty"`
	WorkflowSHAs        []string `json:"workflow_shas,omitempty"`
	Refs                []string `json:"refs,omitempty"`
	RequireRefProtected bool     `json:"require_ref_protected,omitempty"`
	Environments        []string `json:"environments,omitempty"`
	EventNames          []string `json:"event_names,omitempty"`
	MaxTTLSeconds       int      `json:"max_ttl_seconds,omitempty"`
	RequireSingleUse    bool     `json:"require_single_use,omitempty"`
}

// repositories reads IAM_REPOSITORIES — which GitHub repositories speak, and
// for which CI application:
//
//	{"hanzoai":             {"org":"hanzo","app":"ci","owner_id":"76520960"},
//	 "hanzo-apps/network":  {"org":"hanzo","app":"sites-ci","owner_id":"…"},
//	 "luxfi/node@refs/heads/main": {"org":"lux","app":"ci","owner_id":"…"}}
//
// A key is an account, one repository of it, or one ref of that repository,
// always exact. The account id is required: a GitHub account can be renamed and
// its old name registered by someone else, and the id is the one claim that
// cannot follow the name. An entry missing any required field or violating
// signing-principal invariants refuses the whole map, for the reason workloads
// gives.
func repositories() (map[string]repository, error) {
	raw := strings.TrimSpace(os.Getenv(envRepositories))
	if raw == "" {
		return nil, nil
	}
	var repos map[string]repository
	if err := json.Unmarshal([]byte(raw), &repos); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", envRepositories, err)
	}
	for key, r := range repos {
		if err := validateRepositoryConfig(key, r); err != nil {
			return nil, fmt.Errorf("%s: %w", envRepositories, err)
		}
	}
	return repos, nil
}

func validateRepositoryConfig(key string, r repository) error {
	name, keyRef, hasAt := strings.Cut(key, "@")
	owner, repo, hasRepo := strings.Cut(name, "/")
	bad := owner == "" || strings.ContainsAny(key, " *?") ||
		(hasRepo && (repo == "" || strings.Contains(repo, "/"))) ||
		(hasAt && (!hasRepo || !strings.HasPrefix(keyRef, "refs/")))
	ownerID, err := strconv.ParseInt(r.OwnerID, 10, 64)
	if bad || err != nil || ownerID <= 0 || r.Org == "" || r.App == "" {
		return fmt.Errorf("%q must map an account, <owner>/<repo> or <owner>/<repo>@<ref> to {org, app, owner_id}", key)
	}
	if r.RepositoryID != "" {
		if !hasRepo {
			return fmt.Errorf("%q sets repository_id on an account-wide key; pin a specific <owner>/<repo>", key)
		}
		repoID, err := strconv.ParseInt(r.RepositoryID, 10, 64)
		if err != nil || repoID <= 0 {
			return fmt.Errorf("%q has invalid repository_id %q", key, r.RepositoryID)
		}
	}
	if r.Audience != "" {
		if normalizeIssuer(r.Audience) == "" || strings.ContainsAny(r.Audience, " \t\r\n*?") {
			return fmt.Errorf("%q has invalid audience %q", key, r.Audience)
		}
	}
	if r.MaxTTLSeconds < 0 {
		return fmt.Errorf("%q has negative max_ttl_seconds %d", key, r.MaxTTLSeconds)
	}
	for _, refPat := range r.Refs {
		if !validRefPattern(refPat) {
			return fmt.Errorf("%q has invalid release ref pattern %q", key, refPat)
		}
	}
	for _, wfPat := range r.JobWorkflowRefs {
		if !validWorkflowRefPattern(wfPat) {
			return fmt.Errorf("%q has invalid job_workflow_ref pattern %q", key, wfPat)
		}
	}
	for _, wfSHA := range r.JobWorkflowSHAs {
		if !isGitSHA(wfSHA) {
			return fmt.Errorf("%q has invalid job_workflow_sha %q", key, wfSHA)
		}
	}
	for _, wfPat := range r.WorkflowRefs {
		if !validWorkflowRefPattern(wfPat) {
			return fmt.Errorf("%q has invalid workflow_ref pattern %q", key, wfPat)
		}
	}
	for _, wfSHA := range r.WorkflowSHAs {
		if !isGitSHA(wfSHA) {
			return fmt.Errorf("%q has invalid workflow_sha %q", key, wfSHA)
		}
	}
	for _, env := range r.Environments {
		if env == "" || strings.ContainsAny(env, " \t\r\n*?") {
			return fmt.Errorf("%q has invalid environment %q", key, env)
		}
	}
	for _, ev := range r.EventNames {
		if ev == "" || strings.ContainsAny(ev, " \t\r\n*?") {
			return fmt.Errorf("%q has invalid event_name %q", key, ev)
		}
	}
	if r.Signing {
		if !hasRepo {
			return fmt.Errorf("%q: signing mapping must pin a specific <owner>/<repo>", key)
		}
		if r.RepositoryID == "" {
			return fmt.Errorf("%q: signing mapping must declare immutable repository_id", key)
		}
		if len(r.JobWorkflowRefs) == 0 {
			return fmt.Errorf("%q: signing mapping must declare approved job_workflow_refs", key)
		}
		if len(r.Environments) == 0 {
			return fmt.Errorf("%q: signing mapping must declare required environments", key)
		}
		if len(r.EventNames) == 0 {
			return fmt.Errorf("%q: signing mapping must declare approved event_names", key)
		}
		for _, ev := range r.EventNames {
			if slices.Contains(forbiddenSigningEvents, ev) {
				return fmt.Errorf("%q: signing mapping forbids event_name %q", key, ev)
			}
		}
		if hasAt {
			if !validRefPattern(keyRef) {
				return fmt.Errorf("%q: signing mapping key ref %q is not a protected release ref", key, keyRef)
			}
		} else if len(r.Refs) == 0 {
			return fmt.Errorf("%q: signing mapping must pin protected release refs", key)
		}
		if r.MaxTTLSeconds > int(signingMaxTTL.Seconds()) {
			return fmt.Errorf("%q: signing mapping max_ttl_seconds %d exceeds %ds ceiling", key, r.MaxTTLSeconds, int(signingMaxTTL.Seconds()))
		}
	}
	return nil
}

// repositoryAudiences returns IAM's own audiences plus any explicit per-repo
// audience configured in IAM_REPOSITORIES. Non-GitHub assertions never see the
// extra entries, and GitHub assertions are re-checked strictly against the
// matched mapping in verifyRepositoryAudience.
func repositoryAudiences(base []string, repos map[string]repository) []string {
	out := slices.Clone(base)
	for _, r := range repos {
		if aud := normalizeIssuer(r.Audience); aud != "" && !slices.Contains(out, aud) {
			out = append(out, aud)
		}
	}
	return out
}

// verifyRepositoryAudience enforces exact audience binding for a matched GitHub
// repository mapping. Signing mappings (and any mapping with an explicit
// audience) require a single unambiguous `aud` claim matching the expected
// audience; non-signing mappings without a custom audience require one of IAM's
// own issuers (never another mapping's custom audience).
func verifyRepositoryAudience(claims *assertionClaims, r *repository, primaryIss string, iamAudiences []string) *assertionFailure {
	if r == nil {
		return nil
	}
	if r.Audience != "" {
		want := normalizeIssuer(r.Audience)
		if len(claims.Audience) == 1 && normalizeIssuer(claims.Audience[0]) == want {
			return nil
		}
		return &assertionFailure{
			reason:            "invalid_audience",
			iss:               normalizeIssuer(claims.Issuer),
			aud:               []string(claims.Audience),
			expectedAudiences: []string{want},
			err:               jwt.ErrTokenInvalidAudience,
		}
	}
	if r.Signing {
		want := normalizeIssuer(primaryIss)
		if len(claims.Audience) == 1 && normalizeIssuer(claims.Audience[0]) == want {
			return nil
		}
		return &assertionFailure{
			reason:            "invalid_audience",
			iss:               normalizeIssuer(claims.Issuer),
			aud:               []string(claims.Audience),
			expectedAudiences: []string{want},
			err:               jwt.ErrTokenInvalidAudience,
		}
	}
	if slices.ContainsFunc(claims.Audience, func(a string) bool { return slices.Contains(iamAudiences, normalizeIssuer(a)) }) {
		return nil
	}
	return &assertionFailure{
		reason:            "invalid_audience",
		iss:               normalizeIssuer(claims.Issuer),
		aud:               []string(claims.Audience),
		expectedAudiences: iamAudiences,
		err:               jwt.ErrTokenInvalidAudience,
	}
}

// repositoryApp is the matched policy, org, and clientId a GitHub run speaks
// for: the most specific entry that names it — the ref, then the repository,
// then the account — provided every configured identity, repository, workflow,
// ref, environment, and event invariant holds.
func repositoryApp(claims *assertionClaims, repos map[string]repository) (*repository, string, string, error) {
	if normalizeIssuer(claims.Issuer) != githubIssuer {
		return nil, "", "", errors.New("the assertion was not issued by GitHub Actions OIDC")
	}
	owner, repo := claims.RepositoryOwner, claims.Repository
	if owner == "" || !strings.HasPrefix(repo, owner+"/") || !namesRepository(claims) {
		return nil, "", "", errors.New("the assertion does not name a repository")
	}
	for _, key := range []string{repo + "@" + claims.Ref, repo, owner} {
		r, ok := repos[key]
		if !ok {
			continue
		}
		if err := verifyRepositoryClaims(key, &r, claims); err != nil {
			return nil, "", "", err
		}
		return &r, r.Org, r.Org + "-" + r.App, nil
	}
	return nil, "", "", fmt.Errorf("no CI application is configured for the repository %s", repo)
}

func verifyRepositoryClaims(key string, r *repository, claims *assertionClaims) error {
	if claims.RepositoryOwnerID == "" || r.OwnerID != claims.RepositoryOwnerID {
		return fmt.Errorf("%s is configured for GitHub account %s, and this run belongs to account %s", key, r.OwnerID, claims.RepositoryOwnerID)
	}
	if r.RepositoryID != "" {
		if claims.RepositoryID == "" {
			return fmt.Errorf("%s requires immutable repository_id %s, but the assertion omitted repository_id", key, r.RepositoryID)
		}
		if claims.RepositoryID != r.RepositoryID {
			return fmt.Errorf("%s is configured for repository_id %s, and this run belongs to repository_id %s", key, r.RepositoryID, claims.RepositoryID)
		}
	}
	if r.Signing {
		if !isGitSHA(claims.SHA) {
			return fmt.Errorf("%s requires a valid commit sha, got %q", key, claims.SHA)
		}
		if claims.Ref == "" || !validReleaseRefValue(claims.Ref) {
			return fmt.Errorf("%s requires a protected release ref, got %q", key, claims.Ref)
		}
	}
	if len(r.Refs) > 0 {
		if claims.Ref == "" || !matchAnyRefPattern(r.Refs, claims.Ref) {
			return fmt.Errorf("%s does not permit ref %q", key, claims.Ref)
		}
	}
	if r.RequireRefProtected && claims.RefProtected != "true" {
		return fmt.Errorf("%s requires ref_protected=true, got %q", key, claims.RefProtected)
	}
	if r.Signing || len(r.JobWorkflowRefs) > 0 {
		if claims.JobWorkflowRef == "" || !matchAnyWorkflowRefPattern(r.JobWorkflowRefs, claims.JobWorkflowRef) {
			return fmt.Errorf("%s does not permit job_workflow_ref %q", key, claims.JobWorkflowRef)
		}
	}
	if r.Signing || len(r.JobWorkflowRefs) > 0 || len(r.JobWorkflowSHAs) > 0 {
		if !isGitSHA(claims.JobWorkflowSHA) {
			return fmt.Errorf("%s requires a valid immutable job_workflow_sha, got %q", key, claims.JobWorkflowSHA)
		}
		if len(r.JobWorkflowSHAs) > 0 && !slices.Contains(r.JobWorkflowSHAs, claims.JobWorkflowSHA) {
			return fmt.Errorf("%s does not permit job_workflow_sha %q", key, claims.JobWorkflowSHA)
		}
	}
	if len(r.WorkflowRefs) > 0 {
		if claims.WorkflowRef == "" || !matchAnyWorkflowRefPattern(r.WorkflowRefs, claims.WorkflowRef) {
			return fmt.Errorf("%s does not permit workflow_ref %q", key, claims.WorkflowRef)
		}
		if !isGitSHA(claims.WorkflowSHA) {
			return fmt.Errorf("%s requires a valid immutable workflow_sha, got %q", key, claims.WorkflowSHA)
		}
	} else if r.Signing && (claims.WorkflowRef != "" || claims.WorkflowSHA != "") {
		if !isGitSHA(claims.WorkflowSHA) {
			return fmt.Errorf("%s requires a valid immutable workflow_sha when workflow_ref is present, got %q", key, claims.WorkflowSHA)
		}
	}
	if len(r.WorkflowSHAs) > 0 && !slices.Contains(r.WorkflowSHAs, claims.WorkflowSHA) {
		return fmt.Errorf("%s does not permit workflow_sha %q", key, claims.WorkflowSHA)
	}
	if r.Signing || len(r.Environments) > 0 {
		if claims.Environment == "" || !slices.Contains(r.Environments, claims.Environment) {
			return fmt.Errorf("%s does not permit environment %q", key, claims.Environment)
		}
	}
	if r.Signing {
		if claims.EventName == "" || slices.Contains(forbiddenSigningEvents, claims.EventName) {
			return fmt.Errorf("%s forbids event_name %q for signing", key, claims.EventName)
		}
	}
	if r.Signing || len(r.EventNames) > 0 {
		if claims.EventName == "" || !slices.Contains(r.EventNames, claims.EventName) {
			return fmt.Errorf("%s does not permit event_name %q", key, claims.EventName)
		}
	}
	return nil
}

// isGitSHA reports whether s is a lowercase 40-char (SHA-1) or 64-char (SHA-256)
// hexadecimal git object ID.
func isGitSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// validReleaseRefValue reports whether ref is a safe concrete branch or tag ref
// (never a pull-request ref, never relative traversal, never whitespace).
func validReleaseRefValue(ref string) bool {
	if ref == "" || strings.ContainsAny(ref, " \t\r\n*?") || strings.Contains(ref, "..") {
		return false
	}
	if rest, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		return rest != ""
	}
	if rest, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		return rest != ""
	}
	return false
}

// validRefPattern validates a release ref allowlist entry: an exact branch/tag
// ref or a bounded trailing-wildcard prefix under refs/tags/ or a named
// refs/heads/<prefix>* branch hierarchy. PR refs, bare wildcards, and
// refs/heads/* are rejected.
func validRefPattern(pat string) bool {
	if pat == "" || strings.ContainsAny(pat, " \t\r\n?") || strings.Contains(pat, "..") {
		return false
	}
	if star := strings.IndexByte(pat, '*'); star >= 0 && star != len(pat)-1 {
		return false
	}
	if rest, ok := strings.CutPrefix(pat, "refs/tags/"); ok {
		return rest != ""
	}
	if rest, ok := strings.CutPrefix(pat, "refs/heads/"); ok {
		return rest != "" && rest != "*"
	}
	return false
}

func matchRefPattern(pat, val string) bool {
	if !validReleaseRefValue(val) {
		return false
	}
	if prefix, ok := strings.CutSuffix(pat, "*"); ok {
		return strings.HasPrefix(val, prefix) && len(val) > len(prefix)
	}
	return val == pat
}

func matchAnyRefPattern(pats []string, val string) bool {
	for _, p := range pats {
		if matchRefPattern(p, val) {
			return true
		}
	}
	return false
}

// validWorkflowRefPattern validates an approved workflow reference pattern:
// `<owner>/<repo>/.github/workflows/<file>@<ref-pattern-or-git-sha>`.
// The workflow path before `@` must be exact (no wildcards or traversal).
func validWorkflowRefPattern(pat string) bool {
	if pat == "" || strings.ContainsAny(pat, " \t\r\n?") || strings.Contains(pat, "..") {
		return false
	}
	wfPath, target, ok := strings.Cut(pat, "@")
	if !ok || wfPath == "" || target == "" || strings.Contains(target, "@") {
		return false
	}
	if strings.Contains(wfPath, "*") {
		return false
	}
	repoPart, filePart, ok := strings.Cut(wfPath, "/.github/workflows/")
	if !ok || filePart == "" || strings.HasPrefix(filePart, "/") {
		return false
	}
	owner, repo, ok := strings.Cut(repoPart, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return false
	}
	return isGitSHA(target) || validRefPattern(target)
}

func matchWorkflowRefPattern(pat, val string) bool {
	if val == "" || strings.ContainsAny(val, " \t\r\n*?") || strings.Contains(val, "..") {
		return false
	}
	patPath, patTarget, ok := strings.Cut(pat, "@")
	if !ok {
		return false
	}
	valPath, valTarget, ok := strings.Cut(val, "@")
	if !ok || valPath != patPath || strings.Contains(valTarget, "@") {
		return false
	}
	if isGitSHA(patTarget) {
		return valTarget == patTarget
	}
	return matchRefPattern(patTarget, valTarget)
}

func matchAnyWorkflowRefPattern(pats []string, val string) bool {
	for _, p := range pats {
		if matchWorkflowRefPattern(p, val) {
			return true
		}
	}
	return false
}

func requestedLifetime(c *zip.Ctx) string {
	for _, k := range []string{"lifetime", "ttl", "expires_in"} {
		if v := strings.TrimSpace(param(c, k)); v != "" {
			return v
		}
	}
	return ""
}

// resolveWorkloadTTL computes the minted access token lifetime, clamping
// signing / high-assurance principals server-side to <= 300s, rejecting
// explicit requests exceeding the ceiling, and rejecting over-long signing
// assertions.
func resolveWorkloadTTL(app *schema.Application, r *repository, claims *assertionClaims, requested string, now time.Time) (time.Duration, int, string, error) {
	var maxTTL time.Duration
	if r != nil && r.Signing {
		maxTTL = signingMaxTTL
		if r.MaxTTLSeconds > 0 {
			if configured := time.Duration(r.MaxTTLSeconds) * time.Second; configured < maxTTL {
				maxTTL = configured
			}
		}
		if claims.ExpiresAt == nil || claims.ExpiresAt.Time.Sub(now) > signingMaxTTL+assertionLeeway {
			return 0, 400, "invalid_grant", fmt.Errorf("assertion lifetime exceeds maximum %ds for signing principal", int(signingMaxTTL.Seconds()))
		}
		if claims.IssuedAt != nil && claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) > signingMaxTTL+2*assertionLeeway {
			return 0, 400, "invalid_grant", fmt.Errorf("assertion validity window exceeds maximum %ds for signing principal", int(signingMaxTTL.Seconds()))
		}
	} else if r != nil && r.MaxTTLSeconds > 0 {
		maxTTL = time.Duration(r.MaxTTLSeconds) * time.Second
	}

	ttl := appTTL(app)
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	if requested != "" {
		sec, err := strconv.Atoi(requested)
		if err != nil || sec <= 0 {
			return 0, 400, "invalid_request", errors.New("lifetime must be a positive integer number of seconds")
		}
		want := time.Duration(sec) * time.Second
		if maxTTL > 0 && want > maxTTL {
			return 0, 400, "invalid_request", fmt.Errorf("requested lifetime %ds exceeds maximum %ds", sec, int(maxTTL.Seconds()))
		}
		if want < ttl {
			ttl = want
		}
	}
	return ttl, 0, "", nil
}

// workloadJTIName derives a fixed-length, issuer-scoped storage key for an
// assertion jti so two issuers can never collide and raw jti values stay out of
// storage keys.
func workloadJTIName(issuer, jti string) string {
	sum := sha256.Sum256([]byte(normalizeIssuer(issuer) + "\x00" + jti))
	return workloadJTIPrefix + hex.EncodeToString(sum[:])
}

// workloadJTIPurged is when expired workload jti rows were last swept, in unix seconds.
var workloadJTIPurged atomic.Int64

// claimWorkloadJTI atomically records (issuer, jti) as consumed until expiresAt.
// Uses orm.DB.CreateIfAbsent (first-writer-wins across both SQLite and Hanzo SQL
// replicas), so concurrent exchanges presenting the same jti let at most one
// proceed and reject every replay with errAssertionReplayed. Expired rows are
// swept opportunistically and may be reclaimed atomically under a row lock.
func claimWorkloadJTI(ctx context.Context, db orm.DB, issuer, jti, subject string, expiresAt, now time.Time) error {
	if strings.TrimSpace(jti) == "" {
		return errMissingJTI
	}
	name := workloadJTIName(issuer, jti)
	id := challengeOwner + "/" + name
	exp := expiresAt.Unix()
	if minExp := now.Add(assertionLeeway).Unix(); exp < minExp {
		exp = minExp
	}

	row := orm.New[schema.LoginChallenge](db)
	row.Owner = challengeOwner
	row.Name = name
	row.CreatedTime = now.UTC().Format(time.RFC3339)
	row.Kind = KindWorkloadJTI
	row.Subject = subject
	row.Used = true
	row.ExpireIn = exp
	row.SetId(id)
	row.CreatedAt, row.UpdatedAt = now, now
	if err := orm.SerializeFields(row); err != nil {
		return err
	}
	created, err := db.CreateIfAbsent(ctx, row.Key(), row)
	if err != nil {
		return err
	}
	if created {
		sweepWorkloadJTIs(ctx, db, now)
		return nil
	}

	// Row already exists. Under a row lock, reject live claims as replays and
	// atomically reclaim rows whose TTL has already elapsed.
	err = db.RunInTransaction(ctx, func(tx orm.DB) error {
		existing, err := orm.GetForUpdate[schema.LoginChallenge](tx, id)
		if err != nil {
			return err
		}
		if existing.Kind != KindWorkloadJTI || existing.ExpireIn >= now.Unix() {
			return errAssertionReplayed
		}
		existing.CreatedTime = now.UTC().Format(time.RFC3339)
		existing.Subject = subject
		existing.Used = true
		existing.ExpireIn = exp
		return existing.UpdateCtx(ctx)
	})
	if errors.Is(err, orm.ErrNotFound) {
		// An expired row was swept between CreateIfAbsent and GetForUpdate; retry once.
		created, err = db.CreateIfAbsent(ctx, row.Key(), row)
		if err != nil {
			return err
		}
		if !created {
			return errAssertionReplayed
		}
	} else if err != nil {
		return err
	}
	sweepWorkloadJTIs(ctx, db, now)
	return nil
}

// sweepWorkloadJTIs opportunistically evicts expired workload jti rows at most
// once per workloadJTISweepInterval seconds.
func sweepWorkloadJTIs(ctx context.Context, db orm.DB, now time.Time) {
	last := workloadJTIPurged.Load()
	if now.Unix()-last < workloadJTISweepInterval || !workloadJTIPurged.CompareAndSwap(last, now.Unix()) {
		return
	}
	if _, err := purgeWorkloadJTIs(ctx, db, now, workloadJTIPurgeBatch); err != nil {
		slog.Warn("iam: workload jti sweep failed", "err", err)
	}
}

// purgeWorkloadJTIs deletes up to limit expired workload jti replay records.
func purgeWorkloadJTIs(ctx context.Context, db orm.DB, cutoff time.Time, limit int) (int, error) {
	stale, err := orm.TypedQuery[schema.LoginChallenge](db).
		Filter("Owner=", challengeOwner).
		Filter("Kind=", KindWorkloadJTI).
		Filter("ExpireIn>", 0).
		Filter("ExpireIn<", cutoff.Unix()).
		Limit(limit).
		GetAll(ctx)
	if err != nil {
		if errors.Is(err, orm.ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, row := range stale {
		if row == nil || row.Kind != KindWorkloadJTI {
			continue
		}
		if err := row.DeleteCtx(ctx); err != nil && !errors.Is(err, orm.ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}

// namesRepository reports whether the run's subject is the repository its claims
// name, in either spelling GitHub signs: `repo:<owner>/<name>:…`, or the
// immutable `repo:<owner>@<owner id>/<name>@<repository id>:…`, whose ids must
// be the ones the token states — the spelling a run of hanzo-inc/app carries.
func namesRepository(claims *assertionClaims) bool {
	rest, ok := strings.CutPrefix(claims.Subject, "repo:")
	if !ok {
		return false
	}
	who, _, ok := strings.Cut(rest, ":")
	if !ok {
		return false
	}
	if who == claims.Repository {
		return true
	}
	name := strings.TrimPrefix(claims.Repository, claims.RepositoryOwner+"/")
	return claims.RepositoryOwnerID != "" && claims.RepositoryID != "" &&
		who == claims.RepositoryOwner+"@"+claims.RepositoryOwnerID+"/"+name+"@"+claims.RepositoryID
}

// grantsSupported is the grant list discovery advertises for the issuer iss. Every
// entry is implemented AND reachable here: the workload grant appears only where a
// cluster issuer is configured, because a deployment without one does not offer it
// and a document that says otherwise sends clients at a grant that refuses them.
// Agent registration (agent.go) is the same rule per issuer: where iss offers it,
// the claim poll's grant, and jwt-bearer, which is how its assertion is exchanged
// whether or not any cluster is configured.
func grantsSupported(iss string) []string {
	g := []string{"authorization_code", "refresh_token", "client_credentials", "password", grantTypeTokenExchange, deviceGrant}
	bearer := false
	if set, err := clusters(); err == nil && len(set) > 0 {
		bearer = true
	}
	if agentOffered(iss) {
		g = append(g, agentClaimGrant)
		bearer = true
	}
	if bearer {
		g = append(g, grantTypeAssertion)
	}
	return g
}
