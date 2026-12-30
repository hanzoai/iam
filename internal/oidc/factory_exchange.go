// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
	"zap-proto.io/zip"
)

const (
	factoryIAMIssuer      = fr.IAMIssuer
	factoryExchangePath   = zip.CallPath + fr.ExchangeScope
	maxChecksSourceWindow = 5 * time.Minute
)

var errFactoryExchange = errors.New("iam: private Factory workload exchange refused")

// FactoryExchangeConfig is an explicit startup capability. SigningKeys returns
// the independent projector's pinned public keys for exactly the named issuer. It is called
// once at boot, never for an untrusted key ID or a caller-provided URL.
type FactoryExchangeConfig struct {
	Bind                       netip.AddrPort
	TLS                        *tls.Config
	GitClientID, CloudClientID string
	// Enroll both Cloud check operations explicitly. Neither is implied by
	// a release or source grant, even when the IAM app declares the scopes.
	EnableChecks bool
	// ChecksSource pins a single approved bound task, independent of claim and report.
	ChecksSource *fr.ChecksSnapshot
	// Absolute approval deadline shared by every replica. Never refresh at boot.
	ChecksSourceUntil time.Time
	// Push is separately opt-in. Neither Source nor Checks implies push.
	Push *fr.PushPolicy
	// Keep the two service signing authorities disjoint during rotation.
	GitProjectionKeyIDs, CloudProjectionKeyIDs []string
	SigningKeys                                func(context.Context, string) (map[string]*mldsa.PublicKey, error)
}

type factoryGrant struct {
	peer, clientID, audience, subject string
}

type factoryExchange struct {
	db                orm.DB
	issuer            *cluster
	keys              map[string]map[string]*mldsa.PublicKey
	grants            map[string]factoryGrant
	push              fr.PushPolicy
	checksSource      fr.ChecksSnapshot
	checksSourceUntil time.Time
}

// Reuse IAM_WORKLOADS, but require a unique exact binding for each pinned
// client. Identically named accounts in different namespaces are ambiguous.
func factoryAccountSubject(orgs map[string]string, clientID string) string {
	if len(clientID) > 512 || strings.ContainsAny(clientID, "*? \r\n\t") {
		return ""
	}
	var sub string
	for sa, org := range orgs {
		_, name := serviceAccount(saSubject + sa)
		if org == "hanzo" && org+"-"+name == clientID {
			if sub != "" {
				return ""
			}
			sub = saSubject + sa
		}
	}
	return sub
}

func validChecksSource(s fr.ChecksSnapshot) bool {
	return s.Assignment.Repository == "hanzoai/git" && s.Assignment.Revision == s.Assignment.WorkflowCommit && s.Valid()
}

func newFactoryExchange(ctx context.Context, db orm.DB, cfg FactoryExchangeConfig) (*factoryExchange, error) {
	resolver := activeResolver.Load()
	pin := os.Getenv(releaseIssuerEnv)
	// The ordinary cluster registry supplies only the reviewed issuer
	// spelling. Never read discovery keys or use its mutable JWKS cache.
	registered, err := clusters()
	if err != nil || pin == "https://hanzo.ai" || !trustedReleaseCluster(pin, registered[pin]) {
		return nil, errFactoryExchange
	}
	k := &cluster{iss: pin, exactIssuer: true}
	if ctx.Err() != nil || db == nil || cfg.SigningKeys == nil || cfg.GitClientID == cfg.CloudClientID ||
		resolver == nil || resolver.def != factoryIAMIssuer || resolver.devHostRelative ||
		pin == factoryIAMIssuer {
		return nil, errFactoryExchange
	}
	orgs, err := workloads()
	if err != nil {
		return nil, errFactoryExchange
	}
	git := factoryGrant{fr.GitSAN, cfg.GitClientID, "hanzo-cloud", factoryAccountSubject(orgs, cfg.GitClientID)}
	cloud := factoryGrant{fr.CloudSAN, cfg.CloudClientID, "hanzo-git", factoryAccountSubject(orgs, cfg.CloudClientID)}
	if git.subject == "" || cloud.subject == "" {
		return nil, errFactoryExchange
	}
	ex := &factoryExchange{
		db: db, issuer: k, keys: map[string]map[string]*mldsa.PublicKey{},
		grants: map[string]factoryGrant{submitScope: git, statusScope: git, sourceScope: cloud},
	}
	if cfg.EnableChecks {
		ex.grants[checksClaimScope] = cloud
		ex.grants[checksReportScope] = cloud
	}
	if cfg.ChecksSource != nil || !cfg.ChecksSourceUntil.IsZero() {
		left := cfg.ChecksSourceUntil.Sub(nowFunc())
		if cfg.ChecksSource == nil || left < time.Second || left > maxChecksSourceWindow {
			return nil, errFactoryExchange
		}
		ex.checksSourceUntil = cfg.ChecksSourceUntil
		ex.checksSource = *cfg.ChecksSource
		if !validChecksSource(ex.checksSource) {
			return nil, errFactoryExchange
		}
		ex.grants[checksSourceScope] = cloud
	}
	if cfg.Push != nil {
		if !cfg.Push.Valid() {
			return nil, errFactoryExchange
		}
		ex.push = *cfg.Push
		ex.grants[pushScope] = cloud
	}
	keys, err := cfg.SigningKeys(ctx, pin)
	if err != nil || len(keys) == 0 {
		return nil, errFactoryExchange
	}
	seen := map[string]bool{}
	for peer, ids := range map[string][]string{fr.GitSAN: cfg.GitProjectionKeyIDs, fr.CloudSAN: cfg.CloudProjectionKeyIDs} {
		if len(ids) == 0 {
			return nil, errFactoryExchange
		}
		ex.keys[peer] = map[string]*mldsa.PublicKey{}
		for _, id := range ids {
			key := keys[id]
			if id == "" || strings.TrimSpace(id) != id || key == nil || key.Parameters() != mldsa.MLDSA65() || seen[string(key.Bytes())] {
				return nil, errFactoryExchange
			}
			seen[string(key.Bytes())] = true
			ex.keys[peer][id] = key
		}
	}
	if len(seen) != len(keys) {
		return nil, errFactoryExchange
	}
	for scope, grant := range ex.grants {
		if _, _, err := ex.authorize(ctx, grant, scope); err != nil {
			return nil, errFactoryExchange
		}
	}
	return ex, nil
}

// Resolve the current application, explicit scope and exact membership again
// on every request. Boot-time checks must never turn into cached authority.
func (ex *factoryExchange) authorize(ctx context.Context, grant factoryGrant, scope string) (*schema.Application, *machine, error) {
	app, err := store.GetApplicationByClientId(ctx, ex.db, grant.clientID)
	if err != nil || !declaredWorkload(app, "hanzo") || app.ClientId != grant.clientID {
		return nil, nil, errFactoryExchange
	}
	held, err := machineScope(app, scope)
	if err != nil || held != scope {
		return nil, nil, errFactoryExchange
	}
	m, err := readMachineAt(ctx, ex.db, app, factoryIAMIssuer, origin{path: factoryExchangePath})
	if err != nil || m.signer.alg != algMLDSA65 || m.signer.issuer != factoryIAMIssuer ||
		!releaseApplication(app, scope, grant.audience, m.releaseMember) {
		return nil, nil, errFactoryExchange
	}
	return app, m, nil
}

func validFactoryChallenge(s string) bool {
	const size = 32
	if len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == size && !bytes.Equal(raw, make([]byte, size)) && base64.RawURLEncoding.EncodeToString(raw) == s
}

func (ex *factoryExchange) exchange(ctx context.Context, peer string, in *fr.ExchangeRequest) (*fr.ExchangeResponse, error) {
	if in == nil || ctx.Err() != nil || !validFactoryChallenge(in.Challenge) ||
		in.Assertion == "" || len(in.Assertion) > 16<<10 || strings.ContainsAny(in.Assertion, " \r\n\t") {
		return nil, errFactoryExchange
	}
	g, ok := ex.grants[in.Scope]
	if !ok || g.peer != peer || in.ClientID != g.clientID || in.Audience != g.audience {
		return nil, errFactoryExchange
	}
	claims, err := verifyAssertionWith(in.Assertion, []string{factoryIAMIssuer}, nil,
		map[string]*cluster{ex.issuer.iss: ex.issuer}, []string{algMLDSA65, policy.AlgMLDSA65}, func(k *cluster, kid string) (any, error) {
			if key := ex.keys[peer][kid]; k == ex.issuer && key != nil {
				return key, nil
			}
			return nil, errNoKey
		})
	want := fr.ProjectionBinding{Org: "hanzo", Service: g.peer, ClientID: g.clientID, Scope: in.Scope, Resource: g.audience}
	if err != nil || claims.Subject != g.subject || claims.ID != in.Challenge || claims.Factory == nil || *claims.Factory != want ||
		claims.ExpiresAt == nil || claims.IssuedAt == nil || claims.NotBefore == nil || !claims.NotBefore.Equal(claims.IssuedAt.Time) ||
		claims.ExpiresAt.Sub(claims.IssuedAt.Time) > fr.ProjectionTTL {
		return nil, errFactoryExchange
	}
	if (in.Scope == pushScope) != (claims.FactoryPush != nil) || claims.FactoryPush != nil && !ex.push.Allows(*claims.FactoryPush) {
		return nil, errFactoryExchange
	}
	// Only the signed projection may identify the task. A different attempt,
	// even on the same protected revision, needs a fresh enrollment.
	if (in.Scope == checksSourceScope) != (claims.FactoryChecksSource != nil) ||
		claims.FactoryChecksSource != nil && *claims.FactoryChecksSource != ex.checksSource {
		return nil, errFactoryExchange
	}
	app, m, err := ex.authorize(ctx, g, in.Scope)
	if err != nil || !releaseWorkload(app, in.Scope, in.Audience, factoryIAMIssuer, claims, ex.issuer, m.releaseMember) {
		return nil, errFactoryExchange
	}
	now := nowFunc()
	ttl, _, _, err := resolveWorkloadTTL(app, nil, claims, "", now)
	ttl = min(ttl, signingMaxTTL, claims.ExpiresAt.Time.Sub(now).Truncate(time.Second))
	if in.Scope == checksSourceScope {
		ttl = min(ttl, ex.checksSourceUntil.Sub(now).Truncate(time.Second))
	}
	if err != nil || ttl < time.Second || claims.IssuedAt.After(now) ||
		claims.NotBefore.After(now) || ctx.Err() != nil {
		return nil, errFactoryExchange
	}

	// Each short-lived signed projection is bound to its challenge. Spend
	// it once across scopes and replicas,
	// only after all policy checks. An ambiguous mint never refunds a claim.
	if err := claimWorkloadJTI(ctx, ex.db, claims.Issuer, "factory-exchange/"+in.Challenge, claims.Subject, claims.ExpiresAt.Time.Add(assertionLeeway), now); err != nil {
		return nil, errFactoryExchange
	}
	deadline := now.Add(ttl).Truncate(time.Second)
	if in.Scope == checksSourceScope {
		// Different signed challenges can race for the same approved assignment.
		// Spend the task too, before minting. Neither claim is ever refunded.
		a := ex.checksSource.Assignment
		key := "factory-checks-source/" + a.RepositoryID + "/" + a.TaskID
		if err := claimWorkloadJTI(ctx, ex.db, claims.Issuer, key, claims.Subject, ex.checksSourceUntil.Add(assertionLeeway), now); err != nil ||
			ctx.Err() != nil || !nowFunc().Before(deadline) {
			return nil, errFactoryExchange
		}
	}
	signer := *m.signer
	signer.factoryScope = in.Scope
	signer.factoryPush = claims.FactoryPush
	signer.factoryChecksSource = claims.FactoryChecksSource
	m.signer = &signer
	token, err := m.token(ctx, ex.db, app, in.Scope, in.Audience, "wl", ttl, now)
	if err != nil {
		return nil, errFactoryExchange
	}
	recordMint(ctx, ex.db, schema.ActionWorkloadToken, claims.Subject, app.GetId(), factoryExchangePath)
	if in.Scope == checksSourceScope && (ctx.Err() != nil || !nowFunc().Before(deadline)) {
		return nil, errFactoryExchange
	}
	return &fr.ExchangeResponse{AccessToken: token.AccessToken, Challenge: in.Challenge, ExpiresIn: int64(token.ExpiresIn)}, nil
}
