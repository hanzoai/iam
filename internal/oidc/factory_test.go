// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/mldsa"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
)

func TestFactoryReleasePolicyPreflight(t *testing.T) {
	p, _, _, _ := factoryFixture(t)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*FactoryReleasePolicy){
		"child":              func(p *FactoryReleasePolicy) { p.IAMOrg = "hanzo/sub" },
		"sibling":            func(p *FactoryReleasePolicy) { p.ReleaseTarget = "oci.hanzo.ai/luxfi/dmz" },
		"self":               func(p *FactoryReleasePolicy) { p.BuildRepositoryID = p.RepositoryID },
		"missing public key": func(p *FactoryReleasePolicy) { p.PublicKey.Pub = "" },
		"private key":        func(p *FactoryReleasePolicy) { p.PublicKey.Priv = "forbidden" },
		"algorithm":          func(p *FactoryReleasePolicy) { p.PublicKey.Alg = "other" },
	} {
		candidate := p
		change(&candidate)
		if candidate.Validate() == nil {
			t.Errorf("accepted invalid policy %s", name)
		}
	}
}

func factoryFixture(t *testing.T) (FactoryReleasePolicy, *mldsa.PrivateKey, string, jwt.MapClaims) {
	t.Helper()
	key, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p := FactoryReleasePolicy{
		Repository: "dmz", OwnerID: 3, RepositoryID: 91001, BuildCommit: strings.Repeat("a", 40),
		IAMOrg: "hanzo", IAMSubject: "5c9f5d0e-2b9a-4a53-9a8c-3f0a1f5f6a11", ReleasePermission: "factory:publish",
		ReleaseTarget: "oci.hanzo.ai/hanzoai/dmz", RecipeDigest: "sha256:" + strings.Repeat("e", 64),
		BuildRepositoryID: 91002, WorkflowBlob: strings.Repeat("c", 40), BuildWorkflowBlob: strings.Repeat("d", 40),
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
		"iam_org": p.IAMOrg, "iam_subject": p.IAMSubject, "release_permission": p.ReleasePermission,
		"release_target": p.ReleaseTarget, "recipe_digest": p.RecipeDigest,
		"repository_url": "https://factory.hanzo.ai/hanzoai/dmz", "job_workflow_repository_id": "91002",
		"workflow_blob_sha": p.WorkflowBlob, "job_workflow_blob_sha": p.BuildWorkflowBlob,
		"gate_jobs": []FactoryReleaseGate{{Job: "test-amd64", Label: "linux-amd64", JobID: "93004", TaskID: "94004", RunnerID: "92006", Conclusion: "success"}},
		"ref":       factoryMain, "ref_protected": "true", "sha": rev, "event_name": "push",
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
		"iam_org": "hanzo/sub", "iam_subject": "00000000-0000-0000-0000-000000000001", "release_permission": "runner",
		"release_target": "oci.hanzo.ai/hanzoai/dmz:latest", "recipe_digest": "sha256:" + strings.Repeat("f", 64),
		"repository_url": "https://github.com/hanzoai/dmz", "job_workflow_repository_id": "91001",
		"workflow_blob_sha": p.BuildWorkflowBlob, "job_workflow_blob_sha": p.WorkflowBlob, "gate_jobs": nil,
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
		func(p *FactoryReleasePolicy) { p.BuildRepositoryID = p.RepositoryID },
		func(p *FactoryReleasePolicy) { p.IAMOrg = "hanzo/sub" },
		func(p *FactoryReleasePolicy) { p.IAMSubject = "" },
		func(p *FactoryReleasePolicy) { p.ReleasePermission = "" },
		func(p *FactoryReleasePolicy) { p.ReleaseTarget = "" },
		func(p *FactoryReleasePolicy) { p.RecipeDigest = "" },
		func(p *FactoryReleasePolicy) { p.WorkflowBlob = "" },
		func(p *FactoryReleasePolicy) { p.BuildWorkflowBlob = "" },
		func(p *FactoryReleasePolicy) { p.BothArchitectures = true },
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

func TestFactoryReleaseScopedPermission(t *testing.T) {
	p, _, _, _ := factoryFixture(t)
	for _, edit := range []func(*FactoryReleasePolicy){
		func(p *FactoryReleasePolicy) { p.IAMOrg = "hanzo/sub" },
		func(p *FactoryReleasePolicy) { p.IAMOrg = "admin" },
		func(p *FactoryReleasePolicy) { p.IAMSubject = strings.ToUpper(p.IAMSubject) },
		func(p *FactoryReleasePolicy) { p.IAMSubject = "00000000-0000-0000-0000-000000000000" },
		func(p *FactoryReleasePolicy) { p.ReleasePermission = "runner" },
		func(p *FactoryReleasePolicy) { p.ReleasePermission = "factory:*" },
		func(p *FactoryReleasePolicy) { p.ReleaseTarget += ":latest" },
		func(p *FactoryReleasePolicy) { p.Repository += "."; p.ReleaseTarget += "." },
		func(p *FactoryReleasePolicy) { p.WorkflowBlob = strings.Repeat("a", 64) },
		func(p *FactoryReleasePolicy) { p.ReleaseTarget = "oci.hanzo.ai/hanzoai/edge" },
		func(p *FactoryReleasePolicy) { p.RecipeDigest = "sha256:" + strings.Repeat("0", 64) },
		func(p *FactoryReleasePolicy) { p.RecipeDigest = "sha256:" + strings.Repeat("F", 64) },
	} {
		invalid := p
		edit(&invalid)
		if invalid.valid() {
			t.Fatal("accepted unscoped release policy")
		}
	}
}

func TestFactoryReleaseMatrixReceipt(t *testing.T) {
	db := openTestDB(t)
	p, key, rev, c := factoryFixture(t)
	p.BothArchitectures = true
	a := FactoryReleaseGate{Job: "test", Label: "linux-amd64", JobID: "93002", TaskID: "94002", RunnerID: "92004", Conclusion: "success"}
	b := FactoryReleaseGate{Job: "test", Label: "linux-arm64", JobID: "93003", TaskID: "94003", RunnerID: "92005", Conclusion: "success"}
	consume := func(g ...FactoryReleaseGate) (*FactoryRelease, error) {
		c["gate_jobs"] = g
		return ConsumeFactoryRelease(t.Context(), db, p, rev, signFactoryFixture(t, c, key, nil))
	}
	for _, edit := range []func(*FactoryReleaseGate){
		func(g *FactoryReleaseGate) { g.Job = "test-advisory" }, func(g *FactoryReleaseGate) { g.Label = a.Label },
		func(g *FactoryReleaseGate) { g.JobID = a.JobID }, func(g *FactoryReleaseGate) { g.TaskID = a.TaskID },
		func(g *FactoryReleaseGate) { g.RunnerID = a.RunnerID }, func(g *FactoryReleaseGate) { g.RunnerID = "92003" },
		func(g *FactoryReleaseGate) { g.TaskID = "094003" }, func(g *FactoryReleaseGate) { g.JobID = "0" },
		func(g *FactoryReleaseGate) { g.Conclusion = "skipped" }, func(g *FactoryReleaseGate) { g.Conclusion = "failure" },
	} {
		wrong := b
		edit(&wrong)
		if receipt, err := consume(a, wrong); !errors.Is(err, errFactoryProof) || receipt != nil {
			t.Fatalf("accepted mismatched matrix gate %v", wrong)
		}
	}
	receipt, err := consume(a, b)
	want := &FactoryRelease{
		IAMOrg: p.IAMOrg, IAMSubject: p.IAMSubject, ReleasePermission: p.ReleasePermission, ReleaseTarget: p.ReleaseTarget, RecipeDigest: p.RecipeDigest,
		OwnerID: "3", RepositoryID: "91001", BuildRepositoryID: "91002", Repository: "hanzoai/dmz", RepositoryURL: "https://factory.hanzo.ai/hanzoai/dmz", Revision: rev,
		Ref: factoryMain, RefProtected: true, Event: "push", WorkflowRef: "hanzoai/dmz/.hanzo/workflows/cicd.yml@refs/heads/main", WorkflowBlob: p.WorkflowBlob,
		BuildWorkflowRef: "hanzoai/ci/.github/workflows/build.yml@" + p.BuildCommit, BuildCommit: p.BuildCommit, BuildWorkflowBlob: p.BuildWorkflowBlob,
		Job: "cicd", JobID: "93005", RunID: "92001", TaskID: "94005", RunnerID: "92003", AttemptID: "92002", Attempt: "1", Gates: []FactoryReleaseGate{a, b},
	}
	if err != nil || !reflect.DeepEqual(receipt, want) {
		t.Fatalf("unexpected receipt %v, error %v", receipt, err)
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

func TestFactoryReleaseServerOnly(t *testing.T) {
	db := openTestDB(t)
	legacy, key, rev, c := factoryFixture(t)
	p := legacy
	p.GitClientID = "git-client-1"
	p.IAMSubject = "hanzo/hanzo-git"
	if p.Validate() != nil {
		t.Fatal("bad service policy")
	}
	deny := func(binding FactoryReleasePolicy) {
		t.Helper()
		receipt, e := ConsumeFactoryRelease(t.Context(), db, binding, rev, signFactoryFixture(t, c, key, nil))
		if receipt != nil || !errors.Is(e, errFactoryProof) {
			t.Fatal("unexpected proof acceptance", e)
		}
	}
	deny(p)
	c["iam_subject"] = p.IAMSubject
	c["iam_client_id"] = p.GitClientID
	c["execution"] = "git-server-v2"
	for _, v := range []any{"92003", "", nil} {
		c["runner_id"] = v
		deny(p)
	}
	delete(c, "runner_id")
	deny(legacy)
	for _, k := range []string{"execution", "iam_client_id", "iam_subject", "task_id", "gate_jobs", "sha", "release_permission"} {
		v := c[k]
		delete(c, k)
		deny(p)
		c[k] = v
	}
	for _, id := range []string{"", "other-client", "git-client-1 *", "*", "git-client-1,other"} {
		bad := p
		bad.GitClientID = id
		deny(bad)
	}
	bad := p
	bad.Repository = "another"
	bad.ReleaseTarget = "oci.hanzo.ai/hanzoai/another"
	if bad.Validate() == nil {
		t.Fatal("non-DMZ enrolled")
	}
	proof := signFactoryFixture(t, c, key, nil)
	r, err := ConsumeFactoryRelease(t.Context(), db, p, rev, proof)
	if err != nil || r.IAMSubject != p.IAMSubject || r.GitClientID != p.GitClientID || r.Execution != "git-server-v2" || r.RunnerID != "" || r.TaskID != "94005" || len(r.Gates) != 1 {
		t.Fatal("bad service receipt", err)
	}
	if _, e := ConsumeFactoryRelease(t.Context(), db, p, rev, proof); !errors.Is(e, errAssertionReplayed) {
		t.Fatal("replay accepted", e)
	}
}
