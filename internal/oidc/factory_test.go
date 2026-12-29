// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/mldsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
)

func factoryFixture(t *testing.T) (FactoryReleasePolicy, *mldsa.PrivateKey, string, jwt.MapClaims) {
	t.Helper()
	key, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p := FactoryReleasePolicy{
		Repository: "dmz", OwnerID: 3, RepositoryID: 91001, BuildCommit: strings.Repeat("a", 40),
		PublicKey: policy.PublicJWK("factory-test", key.PublicKey()),
	}
	rev := strings.Repeat("b", 40)
	at := nowFunc().Unix() - 1
	return p, key, rev, jwt.MapClaims{
		"iss": factoryIssuer, "aud": []string{"https://iam.hanzo.ai/factory/hanzoai/dmz"},
		"sub": "repo:hanzoai@3/dmz@91001:ref:refs/heads/main:run:92001:attempt:1:job:93005:task:94005",
		"jti": "factory:91001:92001:92002:93005:94005",
		"iat": at, "nbf": at, "exp": at + 60,
		"repository_owner": "hanzoai", "repository_owner_id": "3", "repository": "hanzoai/dmz", "repository_id": "91001",
		"ref": factoryMain, "ref_protected": "true", "sha": rev, "event_name": "push",
		"workflow_ref": "hanzoai/dmz/.hanzo/workflows/cicd.yml@refs/heads/main", "workflow_sha": rev,
		"job_workflow_ref": "hanzoai/ci/.github/workflows/build.yml@" + p.BuildCommit, "job_workflow_sha": p.BuildCommit,
		"job": "cicd", "job_id": "93005", "run_id": "92001", "run_attempt": "1", "run_attempt_id": "92002", "task_id": "94005", "runner_id": "92003",
	}
}

func signFactoryFixture(t *testing.T, claims jwt.MapClaims, key *mldsa.PrivateKey, headers map[string]any) string {
	t.Helper()
	j := jwt.NewWithClaims(policy.SigningMethodMLDSA65, claims)
	j.Header["kid"] = "factory-test"
	for k, v := range headers {
		j.Header[k] = v
	}
	signed, err := j.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestFactoryRelease(t *testing.T) {
	db := openTestDB(t)
	p, key, rev, c := factoryFixture(t)
	raw := signFactoryFixture(t, c, key, nil)
	before := nowFunc
	t.Cleanup(func() { nowFunc = before })
	at := time.Unix(c["iat"].(int64), 0)
	for _, offset := range []time.Duration{-time.Second, time.Minute, time.Minute + time.Second} {
		nowFunc = func() time.Time { return at.Add(offset) }
		if receipt, err := ConsumeFactoryRelease(t.Context(), db, p, rev, raw); !errors.Is(err, errFactoryProof) || receipt != nil {
			t.Fatalf("offset %v: %v", offset, err)
		}
	}
	nowFunc = func() time.Time { return at }
	if receipt, err := ConsumeFactoryRelease(t.Context(), db, p, strings.Repeat("f", 40), raw); !errors.Is(err, errFactoryProof) || receipt != nil {
		t.Fatalf("wrong protected main: %v", err)
	}
	if receipt, err := ConsumeFactoryRelease(t.Context(), db, p, rev, raw); err != nil || receipt == nil || receipt.Revision != rev || receipt.Repository != "hanzoai/dmz" || receipt.TaskID != "94005" || receipt.AttemptID != "92002" {
		t.Fatalf("receipt %v error %v", receipt, err)
	}
	nowFunc = func() time.Time { return at.Add(time.Minute - time.Nanosecond) }
	if receipt, err := ConsumeFactoryRelease(t.Context(), db, p, rev, raw); !errors.Is(err, errAssertionReplayed) || receipt != nil {
		t.Fatalf("replayed job: %v", err)
	}
}

func TestFactoryReleaseRejectsUnboundProof(t *testing.T) {
	db := openTestDB(t)
	p, key, rev, c := factoryFixture(t)
	check := func(t *testing.T, binding FactoryReleasePolicy, proof string) {
		t.Helper()
		if receipt, err := ConsumeFactoryRelease(t.Context(), db, binding, rev, proof); !errors.Is(err, errFactoryProof) || receipt != nil {
			t.Fatalf("proof should fail before ledger write: %v", err)
		}
	}
	for name, value := range map[string]any{
		"iss": githubIssuer, "aud": []string{"https://iam.hanzo.ai/factory/hanzoai/dmz", "https://iam.hanzo.ai"},
		"sub": "system:serviceaccount:hanzo:ci", "jti": "extra", "iat": nil, "nbf": nil, "exp": c["iat"].(int64) + 61,
		"repository_owner": "luxfi", "repository_owner_id": "4", "repository": "hanzoai/edge", "repository_id": "91002",
		"ref": "refs/heads/feature", "ref_protected": "false", "sha": p.BuildCommit, "event_name": "pull_request",
		"workflow_ref": "hanzoai/dmz/.github/workflows/cicd.yml@refs/heads/main", "workflow_sha": p.BuildCommit,
		"job_workflow_ref": "hanzoai/ci/.github/workflows/build.yml@main", "job_workflow_sha": rev,
		"job": "test", "job_id": "1", "run_id": "1", "run_attempt": "01", "run_attempt_id": "1", "task_id": "1", "runner_id": "0",
		"environment": "staging",
	} {
		t.Run(name, func(t *testing.T) {
			orig, exists := c[name]
			c[name] = value
			proof := signFactoryFixture(t, c, key, nil)
			if exists {
				c[name] = orig
			} else {
				delete(c, name)
			}
			check(t, p, proof)
		})
	}
	for k, v := range map[string]any{"typ": "access", "kid": "other", "crit": []string{"extra"}} {
		check(t, p, signFactoryFixture(t, c, key, map[string]any{k: v}))
	}
	raw := signFactoryFixture(t, c, key, nil)
	other, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, signFactoryFixture(t, c, other, nil))
	for _, edit := range []func(*FactoryReleasePolicy){
		func(p *FactoryReleasePolicy) { p.OwnerID = 0 },
		func(p *FactoryReleasePolicy) { p.RepositoryID = 0 },
		func(p *FactoryReleasePolicy) { p.Repository = "*" },
		func(p *FactoryReleasePolicy) { p.BuildCommit = "main" },
		func(p *FactoryReleasePolicy) { p.PublicKey = policy.JWK{} },
		func(p *FactoryReleasePolicy) { p.PublicKey.Priv = "not-public" },
		func(p *FactoryReleasePolicy) { p.PublicKey.Use = "enc" },
	} {
		binding := p
		edit(&binding)
		check(t, binding, raw)
	}
	// None of the refusals burn the legitimate task's one use.
	if _, err := ConsumeFactoryRelease(t.Context(), db, p, rev, raw); err != nil {
		t.Fatal(err)
	}
}

func TestFactoryReleaseConcurrentConsumers(t *testing.T) {
	db := openTestDB(t)
	p, key, rev, c := factoryFixture(t)
	raw := signFactoryFixture(t, c, key, nil)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() {
			_, err := ConsumeFactoryRelease(t.Context(), db, p, rev, raw)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, errAssertionReplayed) {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatalf("expected one consumption, got %d", winners)
	}
}

func TestFactoryExcludedFromWorkloadExchange(t *testing.T) {
	_, key, _, c := factoryFixture(t)
	c["sub"] = "system:serviceaccount:hanzo:ci"
	c["aud"] = []string{"https://iam.hanzo.ai"}
	// A configured cluster must not even try to read a key for this issuer.
	set := map[string]*cluster{factoryIssuer: {iss: factoryIssuer}}
	if claims, err := verifyAssertion(signFactoryFixture(t, c, key, nil), []string{"https://iam.hanzo.ai"}, nil, set); err == nil || claims != nil {
		t.Fatal("accepted Factory assertion for generic token exchange")
	}
}
