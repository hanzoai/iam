// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
	"lux.network/crypto/pq/mldsa/mldsa65"
	"zap-proto.io/zip"
)

const testFactoryIssuer = "https://cluster.example"

type exchangeFixture struct {
	db        orm.DB
	public    *zip.App
	cfg       FactoryExchangeConfig
	sa, cloud *mldsa.PrivateKey
	verify    fr.NativeIAM
}

func exchangeTest(t *testing.T) *exchangeFixture {
	t.Helper()
	installIssuerResolver(t, fr.IAMIssuer, "")
	t.Setenv(envClusters, `{"https://cluster.example":{"jwks_uri":"https://unused.invalid/jwks"}}`)
	t.Setenv(envWorkloads, `{"hanzo:git":"hanzo","hanzo:cloud":"hanzo"}`)
	t.Setenv(releaseIssuerEnv, testFactoryIssuer)
	public, db := newServer(t)
	for name, scopes := range map[string][]string{"hanzo-git": {submitScope, statusScope}, "hanzo-cloud": {sourceScope}} {
		a := orm.New[schema.Application](db)
		a.Owner, a.Organization = "hanzo", "hanzo"
		a.ClientId, a.Name = name, name
		a.Cert = "exchange-" + name
		a.ExpireInHours = 1
		seedMLDSACert(t, db, a.Cert)
		a.GrantTypes = []string{"client_credentials", grantTypeAssertion}
		for _, scope := range scopes {
			a.Scopes = append(a.Scopes, &schema.ScopeItem{Name: scope})
		}
		a.SetId(a.GetId())
		if err := a.CreateCtx(t.Context()); err != nil {
			t.Fatal(err)
		}
		seedMembership(t, db, a.GetId(), "hanzo", "member")
	}
	key, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), sharedMLDSAKey(t).Public().(*mldsa65.PublicKey).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cloud, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &exchangeFixture{db: db, public: public, sa: key, cloud: cloud}
	f.cfg = FactoryExchangeConfig{GitProjectionKeyIDs: []string{"cluster"}, CloudProjectionKeyIDs: []string{"cloud"}, GitClientID: "hanzo-git", CloudClientID: "hanzo-cloud", SigningKeys: func(_ context.Context, iss string) (map[string]*mldsa.PublicKey, error) {
		if iss != testFactoryIssuer {
			return nil, errFactoryExchange
		}
		return map[string]*mldsa.PublicKey{"cluster": key.PublicKey(), "cloud": cloud.PublicKey()}, nil
	}}
	f.verify = fr.NativeIAM{Keys: func(kid string) []crypto.PublicKey {
		if kid == "exchange-hanzo-git" || kid == "exchange-hanzo-cloud" {
			return []crypto.PublicKey{pub}
		}
		return nil
	}}
	return f
}

func (f *exchangeFixture) start(t *testing.T) *factoryExchange {
	t.Helper()
	ex, err := newFactoryExchange(t.Context(), f.db, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func (f *exchangeFixture) request(t *testing.T, scope string, change ...func(*jwt.RegisteredClaims)) fr.ExchangeRequest {
	t.Helper()
	return f.requestFor(t, scope, nil, change...)
}
func (f *exchangeFixture) requestFor(t *testing.T, scope string, push *fr.PushCandidate, change ...func(*jwt.RegisteredClaims)) fr.ExchangeRequest {
	t.Helper()
	return f.projectRequest(t, scope, push, nil, change...)
}
func (f *exchangeFixture) projectRequest(t *testing.T, scope string, push *fr.PushCandidate, source *fr.ChecksSnapshot, change ...func(*jwt.RegisteredClaims)) fr.ExchangeRequest {
	t.Helper()
	acct, aud := strings.TrimPrefix(f.cfg.GitClientID, "hanzo-"), "hanzo-cloud"
	if scope == sourceScope || scope == checksSourceScope || scope == checksClaimScope || scope == checksReportScope || scope == pushScope {
		acct, aud = "cloud", "hanzo-git"
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	in := fr.ExchangeRequest{Audience: aud, ClientID: "hanzo-" + acct, Scope: scope, Challenge: base64.RawURLEncoding.EncodeToString(nonce[:])}
	now := time.Now()
	key, id, peer := f.sa, "cluster", fr.GitSAN
	if acct == "cloud" {
		key, id, peer = f.cloud, "cloud", fr.CloudSAN
	}
	c := jwt.RegisteredClaims{Subject: saSubject + "hanzo:" + acct, Issuer: testFactoryIssuer, Audience: jwt.ClaimStrings{fr.IAMIssuer}, IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(fr.ProjectionTTL)), ID: in.Challenge}
	for _, edit := range change {
		edit(&c)
	}
	token := jwt.NewWithClaims(SigningMethodMLDSA65, assertionClaims{RegisteredClaims: c, FactoryPush: push, FactoryChecksSource: source, Factory: &fr.ProjectionBinding{Org: "hanzo", Service: peer, ClientID: in.ClientID, Scope: scope, Resource: aud}})
	token.Header["kid"] = id
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	in.Assertion = raw
	return in
}

func TestFactoryExchangeScopedAndSingleUse(t *testing.T) {
	f := exchangeTest(t)
	ex, other := f.start(t), f.start(t)
	ctx := t.Context()
	for _, scope := range []string{submitScope, statusScope, sourceScope} {
		in := f.request(t, scope)
		peer := fr.GitSAN
		if scope == sourceScope {
			peer = fr.CloudSAN
		}
		out, err := ex.exchange(ctx, peer, &in)
		if err != nil || out.Challenge != in.Challenge || out.ExpiresIn < 1 || out.ExpiresIn > int64(fr.ProjectionTTL/time.Second) ||
			fr.IAMVerifier(f.verify)(ctx, out.AccessToken, in.ClientID, in.Scope) != nil {
			t.Fatalf("invalid private %s receipt", scope)
		}
		if _, err := other.exchange(ctx, peer, &in); err == nil {
			t.Fatal("repeated issuance")
		}
		if scope == submitScope {
			in.Scope = statusScope
			if _, err := other.exchange(ctx, peer, &in); err == nil {
				t.Fatal("reused challenge across scopes")
			}
		}
	}
	short := f.request(t, statusScope, func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(25 * time.Second)) })
	out, err := ex.exchange(ctx, fr.GitSAN, &short)
	if err != nil || out.ExpiresIn < 1 || out.ExpiresIn > 25 {
		t.Fatal("did not clamp to assertion expiry")
	}

	in := f.request(t, submitScope)
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := range 8 {
		instance := []*factoryExchange{ex, other}[i%2]
		wg.Go(func() {
			if _, err := instance.exchange(ctx, fr.GitSAN, &in); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent issuances", wins.Load())
	}
	if n := many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI); n != 5 {
		t.Fatalf("claimed %d challenges", n)
	}
}

func TestFactoryExchangeNeverSpendsBeforeAuthorization(t *testing.T) {
	f := exchangeTest(t)
	ex := f.start(t)
	ctx := t.Context()
	reject := func(peer string, in fr.ExchangeRequest) {
		t.Helper()
		if out, err := ex.exchange(ctx, peer, &in); err == nil || out != nil {
			t.Fatal("unverified workload accepted")
		}
	}
	base := f.request(t, submitScope)
	for _, peer := range []string{"", fr.CloudSAN, fr.RunnerSAN, "git-http.zt"} {
		reject(peer, base)
	}
	for _, edit := range []func(*fr.ExchangeRequest){
		func(v *fr.ExchangeRequest) { v.Assertion = "shared" },
		func(v *fr.ExchangeRequest) { v.Scope = statusScope },
		func(v *fr.ExchangeRequest) { v.Challenge = f.request(t, submitScope).Challenge },
		func(v *fr.ExchangeRequest) { v.Assertion += "!" },
		func(v *fr.ExchangeRequest) { v.Assertion = f.request(t, sourceScope).Assertion },
		func(v *fr.ExchangeRequest) { v.Audience = "https://hanzo.ai" },
		func(v *fr.ExchangeRequest) { v.ClientID = "hanzo-cloud" },
		func(v *fr.ExchangeRequest) { v.Scope += " " + statusScope },
		func(v *fr.ExchangeRequest) { v.Scope = sourceScope },
		func(v *fr.ExchangeRequest) { v.Scope = "factory:publish" },
		func(v *fr.ExchangeRequest) { v.Challenge = "" },
		func(v *fr.ExchangeRequest) { v.Challenge = strings.Repeat("A", 43) },
		func(v *fr.ExchangeRequest) { v.Challenge += "=" },
		func(v *fr.ExchangeRequest) { v.Challenge = v.Challenge[:42] + "B" },
	} {
		in := base
		edit(&in)
		reject(fr.GitSAN, in)
	}
	for _, edit := range []func(*jwt.RegisteredClaims){
		func(c *jwt.RegisteredClaims) { c.Issuer += "/" },
		func(c *jwt.RegisteredClaims) { c.ID = "" },
		func(c *jwt.RegisteredClaims) { c.NotBefore = nil },
		func(c *jwt.RegisteredClaims) { c.IssuedAt = nil },
		func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(1 * time.Hour)) },
		func(c *jwt.RegisteredClaims) { c.Issuer = "https://other.example" },
		func(c *jwt.RegisteredClaims) { c.Subject = saSubject + "sibling:git" },
		func(c *jwt.RegisteredClaims) { c.Audience[0] += "/" },
		func(c *jwt.RegisteredClaims) { c.Audience = append(c.Audience, "https://hanzo.ai") },
		func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second)) },
		func(c *jwt.RegisteredClaims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(20 * time.Second)) },
		func(c *jwt.RegisteredClaims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(20 * time.Second)) },
	} {
		reject(fr.GitSAN, f.request(t, submitScope, edit))
	}
	foreign := *f
	key, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign.sa = key
	reject(fr.GitSAN, foreign.request(t, submitScope))
	legacy := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: testFactoryIssuer, Subject: saSubject + "hanzo:git", Audience: jwt.ClaimStrings{fr.IAMIssuer},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	})
	legacy.Header["kid"] = "cluster"
	old := base
	old.Assertion, err = legacy.SignedString(sharedKey(t))
	if err != nil {
		t.Fatal(err)
	}
	reject(fr.GitSAN, old)
	a, err := store.GetApplicationByClientId(ctx, f.db, base.ClientID)
	if err != nil || a == nil {
		t.Fatal("missing grant fixture")
	}
	a.Scopes = []*schema.ScopeItem{{Name: statusScope}}
	if err := a.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	reject(fr.GitSAN, base)
	seedMembership(t, f.db, "hanzo/hanzo-git", "sibling", "member")
	reject(fr.GitSAN, f.request(t, statusScope))
	if n := many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI); n != 0 {
		t.Fatalf("refused requests spent %d challenges", n)
	}
	if n := many[schema.Token](t, f.db, "Application=", "hanzo-git"); n != 0 {
		t.Fatalf("refused requests issued %d tokens", n)
	}
}

func TestFactoryExchangeNoOrdinaryGrant(t *testing.T) {
	f := exchangeTest(t)
	cluster := newCluster(t, "ignored")
	cluster.mu.Lock()
	cluster.keys = []map[string]any{{"kty": "MLDSA", "alg": algMLDSA65, "kid": "cluster", "x": base64.RawURLEncoding.EncodeToString(f.sa.PublicKey().Bytes())}}
	cluster.mu.Unlock()
	cluster.trust(t, map[string]string{"hanzo:git": "hanzo"})
	t.Setenv(releaseIssuerEnv, cluster.iss)
	in := f.request(t, submitScope, func(c *jwt.RegisteredClaims) { c.Issuer = cluster.iss })
	// Private-purpose credentials are rejected before even evaluating scopes.
	code, data := present(t, f.public, in.Assertion, url.Values{"scope": {submitScope}, "resource": {in.Audience}})
	if code != 400 || data["access_token"] != nil {
		t.Fatalf("private projection public status %d", code)
	}
	// Retain independent coverage of the ordinary SA scope restriction.
	legacy := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{Issuer: cluster.iss, Subject: saSubject + "hanzo:git", Audience: jwt.ClaimStrings{fr.IAMIssuer}, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))})
	legacy.Header["kid"] = "cluster"
	ordinary, err := legacy.SignedString(f.sa)
	if err != nil {
		t.Fatal(err)
	}
	in.Assertion = ordinary
	for _, scope := range []string{submitScope, statusScope, "", submitScope + " " + statusScope} {
		code, data := present(t, f.public, in.Assertion, url.Values{"scope": {scope}, "resource": {in.Audience}})
		if code != 403 || data["access_token"] != nil {
			t.Fatalf("public assertion status %d", code)
		}
	}
	signer := NewMLDSASigner(f.sa, "cluster", factoryIAMIssuer)
	if _, err := signer.SignUserToken(Identity{Id: "hanzo/a"}, "hanzo", "hanzo-cloud", "hanzo-git", "openid "+submitScope, time.Minute, time.Now()); err == nil {
		t.Fatal("ordinary signer minted a private scope")
	}
}

func TestFactoryExchangeOptionalChecks(t *testing.T) {
	f := exchangeTest(t)
	ctx := t.Context()
	disabled := f.start(t)
	cfg := f.cfg
	cfg.EnableChecks = true
	app, err := store.GetApplicationByClientId(ctx, f.db, cfg.CloudClientID)
	if err != nil || app == nil {
		t.Fatal("missing app")
	}
	for _, scope := range []string{checksClaimScope, checksReportScope} {
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("incomplete grant activated checks")
		}
		app.Scopes = append(app.Scopes, &schema.ScopeItem{Name: scope})
		if err := app.UpdateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	enabled, err := newFactoryExchange(ctx, f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{checksClaimScope, checksReportScope} {
		in := f.request(t, scope)
		wrong := in
		wrong.Audience = "hanzo-cloud"
		if _, err := disabled.exchange(ctx, fr.CloudSAN, &in); err == nil {
			t.Fatal("implicit enrollment")
		}
		if _, err := enabled.exchange(ctx, fr.CloudSAN, &wrong); err == nil {
			t.Fatal("wrong audience")
		}
		if _, err := enabled.exchange(ctx, fr.GitSAN, &in); err == nil {
			t.Fatal("wrong peer")
		}
		out, err := enabled.exchange(ctx, fr.CloudSAN, &in)
		if err != nil || fr.IAMVerifier(f.verify)(ctx, out.AccessToken, in.ClientID, scope) != nil ||
			fr.IAMVerifier(f.verify)(ctx, out.AccessToken, in.ClientID, sourceScope) == nil {
			t.Fatal("incorrectly scoped checks grant")
		}
		if _, err := enabled.exchange(ctx, fr.CloudSAN, &in); err == nil {
			t.Fatal("reused challenge")
		}
	}
	app.Scopes = []*schema.ScopeItem{{Name: sourceScope}}
	if err := app.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{checksClaimScope, checksReportScope} {
		in := f.request(t, scope)
		if _, err := enabled.exchange(ctx, fr.CloudSAN, &in); err == nil {
			t.Fatal("scope revocation ignored")
		}
	}
	if many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI) != 2 {
		t.Fatal("unauthorized checks consumed challenge")
	}
}

func TestFactoryExchangeDisjointProjectionKeys(t *testing.T) {
	f := exchangeTest(t)
	ctx := t.Context()
	for _, edit := range []func(*FactoryExchangeConfig){
		func(c *FactoryExchangeConfig) { c.GitProjectionKeyIDs = nil },
		func(c *FactoryExchangeConfig) { c.CloudProjectionKeyIDs = nil },
		func(c *FactoryExchangeConfig) { c.GitProjectionKeyIDs = []string{"other"} },
		func(c *FactoryExchangeConfig) { c.GitProjectionKeyIDs = []string{"cloud"} },
		func(c *FactoryExchangeConfig) {
			c.SigningKeys = func(context.Context, string) (map[string]*mldsa.PublicKey, error) {
				return map[string]*mldsa.PublicKey{"cloud": f.sa.PublicKey(), "cluster": f.sa.PublicKey()}, nil
			}
		},
	} {
		cfg := f.cfg
		edit(&cfg)
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("ambiguous service authority")
		}
	}
	ex := f.start(t)
	in := f.request(t, sourceScope)
	now := time.Now()
	c := assertionClaims{RegisteredClaims: jwt.RegisteredClaims{Subject: saSubject + "hanzo:cloud", Issuer: testFactoryIssuer, Audience: jwt.ClaimStrings{fr.IAMIssuer}, IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: in.Challenge}}
	exact := fr.ProjectionBinding{Org: "hanzo", Service: fr.CloudSAN, ClientID: in.ClientID, Scope: sourceScope, Resource: in.Audience}
	reject := func(claims assertionClaims, kid string, key *mldsa.PrivateKey) {
		t.Helper()
		token := jwt.NewWithClaims(SigningMethodMLDSA65, claims)
		token.Header["kid"] = kid
		var err error
		in.Assertion, err = token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex.exchange(ctx, fr.CloudSAN, &in); err == nil {
			t.Fatal("mismatched native assertion accepted")
		}
	}
	reject(c, "cloud", f.cloud)
	c.Factory = &exact
	reject(c, "cluster", f.sa)
	for _, edit := range []func(*fr.ProjectionBinding){
		func(v *fr.ProjectionBinding) { v.Org = "hanzo/child" },
		func(v *fr.ProjectionBinding) { v.ClientID = "other" },
		func(v *fr.ProjectionBinding) { v.Service = fr.GitSAN },
		func(v *fr.ProjectionBinding) { v.Resource = "hanzo-cloud" },
		func(v *fr.ProjectionBinding) { v.Scope = checksClaimScope },
	} {
		b := exact
		edit(&b)
		c.Factory = &b
		reject(c, "cloud", f.cloud)
	}
	if n := many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI); n != 0 {
		t.Fatalf("denials spent %d challenges", n)
	}
}

func TestFactoryExchangePush(t *testing.T) {
	f := exchangeTest(t)
	ctx := t.Context()
	disabled := f.start(t)
	policy := fr.PushPolicy{RepositoryID: "17", RecipeDigest: "sha256:" + strings.Repeat("a", 64), Namespace: "builds"}
	c := fr.PushCandidate{Org: "hanzo", RepositoryID: policy.RepositoryID, RunID: "2", AttemptID: "3", JobID: "6", TaskID: "77",
		Revision: strings.Repeat("6", 40), RecipeDigest: policy.RecipeDigest, ReleaseTarget: fr.PushTarget,
		Phase: "amd64", Namespace: policy.Namespace, JobName: "pf-runner-example-amd64", PodName: "pf-runner-example-amd64-6kvsr",
		JobUID: "aabbccdd-abcd-abcd-abcd-112233445566", PodUID: "12345678-aaaa-bbbb-cccc-001122334455", Digest: "sha256:" + strings.Repeat("b", 64)}
	c.BuildID = fr.ReleaseBuildID(fr.StatusRequest{RepositoryID: c.RepositoryID, RunID: c.RunID, AttemptID: c.AttemptID, JobID: c.JobID, TaskID: c.TaskID})
	if !policy.Allows(c) {
		t.Fatal("test candidate rejected")
	}
	in := f.requestFor(t, pushScope, &c)
	cfg := f.cfg
	cfg.Push = &policy
	app, err := store.GetApplicationByClientId(ctx, f.db, cfg.CloudClientID)
	if err != nil || app == nil {
		t.Fatal("test app missing")
	}
	app.Scopes = append(app.Scopes, &schema.ScopeItem{Name: "write:package"})
	if app.UpdateCtx(ctx) != nil {
		t.Fatal("test scope")
	}
	if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
		t.Fatal("generic grant implied private push")
	}
	app.Scopes = append(app.Scopes, &schema.ScopeItem{Name: pushScope})
	if app.UpdateCtx(ctx) != nil {
		t.Fatal("test permission")
	}
	if _, err := disabled.exchange(ctx, fr.CloudSAN, &in); err == nil {
		t.Fatal("implicit enrollment")
	}
	ex, err := newFactoryExchange(ctx, f.db, cfg)
	if err != nil {
		t.Fatal("explicit enrollment failed")
	}
	for _, scope := range []string{sourceScope, submitScope, "write:package", pushScope + " write:package"} {
		other := f.requestFor(t, scope, &c)
		if _, err := ex.exchange(ctx, fr.CloudSAN, &other); err == nil {
			t.Fatal("other operation inherited release")
		}
	}
	if _, err := ex.exchange(ctx, fr.GitSAN, &in); err == nil {
		t.Fatal("Git may not issue Cloud publication")
	}
	unbound := f.request(t, pushScope)
	if _, err := ex.exchange(ctx, fr.CloudSAN, &unbound); err == nil {
		t.Fatal("unbound release")
	}
	for _, edit := range []func(*fr.PushCandidate){
		func(x *fr.PushCandidate) { x.Org = "child" },
		func(x *fr.PushCandidate) {
			x.RepositoryID = "19"
			x.BuildID = fr.ReleaseBuildID(fr.StatusRequest{RepositoryID: x.RepositoryID, RunID: x.RunID, AttemptID: x.AttemptID, JobID: x.JobID, TaskID: x.TaskID})
		},
		func(x *fr.PushCandidate) { x.Namespace = "tenant" },
		func(x *fr.PushCandidate) { x.JobID = "7" },
		func(x *fr.PushCandidate) { x.BuildID = "" },
		func(x *fr.PushCandidate) { x.RecipeDigest = "sha256:" + strings.Repeat("d", 64) },
		func(x *fr.PushCandidate) { x.ReleaseTarget += ":tag" },
		func(x *fr.PushCandidate) { x.Phase = "checks" },
		func(x *fr.PushCandidate) { x.Digest = "" },
		func(x *fr.PushCandidate) { x.PodUID = x.JobUID },
	} {
		x := c
		edit(&x)
		bad := f.requestFor(t, pushScope, &x)
		if _, err := ex.exchange(ctx, fr.CloudSAN, &bad); err == nil {
			t.Fatal("invalid release accepted")
		}
	}
	if n := many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI); n != 0 {
		t.Fatalf("denial spent %d challenges", n)
	}
	out, err := ex.exchange(ctx, fr.CloudSAN, &in)
	if err != nil || fr.VerifyWorkload(ctx, f.verify, out.AccessToken, in.ClientID, "hanzo/hanzo-cloud", "hanzo-git", pushScope) != nil {
		t.Fatal("isolated push grant missing")
	}
	if fr.IAMVerifier(f.verify)(ctx, out.AccessToken, in.ClientID, pushScope) == nil {
		t.Fatal("push grant valid on ordinary typed channel")
	}
	if _, err := ex.exchange(ctx, fr.CloudSAN, &in); err == nil {
		t.Fatal("reissued same grant")
	}
	var access Claims
	_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, &access)
	if err != nil || access.FactoryPush == nil || *access.FactoryPush != c || access.ID == "" || access.ExpiresAt.Sub(access.IssuedAt.Time) > fr.ProjectionTTL {
		t.Fatal("lost authenticated push identity")
	}
	app.Scopes = []*schema.ScopeItem{{Name: sourceScope}}
	if app.UpdateCtx(ctx) != nil {
		t.Fatal("revoke scope")
	}
	next := f.requestFor(t, pushScope, &c)
	if _, err := ex.exchange(ctx, fr.CloudSAN, &next); err == nil {
		t.Fatal("revoked permission")
	}
}

// A CI runner identity and the protected Git service may coexist with the
// same application name. Their registry owners and client IDs must differ.
func TestFactoryExchangeRunnerSeparation(t *testing.T) {
	ctx := t.Context()
	f := exchangeTest(t)
	const serviceID = "hanzo-git-factory"
	app, err := store.GetApplicationByName(ctx, f.db, "hanzo", "hanzo-git")
	if err != nil || app == nil {
		t.Fatal("missing release fixture")
	}
	app.ClientId = serviceID
	if err := app.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	f.cfg.GitClientID = serviceID
	t.Setenv(envWorkloads, `{"hanzo:git-factory":"hanzo","hanzo:cloud":"hanzo","hanzo:git":"hanzo"}`)
	runner := offerRunners(t, f.db)
	t.Setenv(envRunnerClient, "")
	if runnerClient() != testRunnerClient {
		t.Fatal("expected the default runner client")
	}
	// Let the verifier recognize both fixture key IDs so rejection proves
	// a claim mismatch, even when a single issuer signs both identities.
	serviceKeys := f.verify.Keys
	f.verify.Keys = func(kid string) []crypto.PublicKey {
		if kid == runner.Cert {
			return serviceKeys("exchange-hanzo-git")
		}
		return serviceKeys(kid)
	}
	ex := f.start(t)
	bad := f.cfg
	bad.GitClientID = testRunnerClient
	if _, err := newFactoryExchange(ctx, f.db, bad); err == nil {
		t.Fatal("runner application selected as a protected service")
	}
	job := jobOf(t, f.db, "hanzo")
	res, body := exchangeRunner(t, f.public, job)
	runnerToken, _ := body["access_token"].(string)
	if res.StatusCode != 200 || runnerToken == "" || body["scope"] != runnerScope {
		t.Fatal("runner exchange failed")
	}
	if claims, err := f.verify.VerifyRaw(runnerToken); err != nil || claims == nil || claims.Runner == nil {
		t.Fatal("runner signature or marker missing")
	}
	verify := fr.IAMVerifier(f.verify)
	in := f.request(t, submitScope)
	for _, raw := range []string{job, runnerToken} {
		bad := in
		bad.Assertion = raw
		if out, err := ex.exchange(ctx, fr.GitSAN, &bad); err == nil || out != nil {
			t.Fatal("runner impersonated the protected service")
		}
		if verify(ctx, raw, serviceID, submitScope) == nil {
			t.Fatal("runner credential admitted for publication")
		}
	}
	out, err := ex.exchange(ctx, fr.GitSAN, &in)
	if err != nil || out == nil || verify(ctx, out.AccessToken, serviceID, submitScope) != nil {
		t.Fatal("private release failed for its enrolled service")
	}
	if verify(ctx, out.AccessToken, testRunnerClient, submitScope) == nil {
		t.Fatal("service grant verified with the runner client ID")
	}
	refusedRunner(t, f.public, "service assertion", in.Assertion)
	refusedRunner(t, f.public, "service access token", out.AccessToken)
}
