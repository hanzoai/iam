// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const releaseTestRepo = "hanzoai/desktop"

func testReleasePolicy(app string) repository {
	file := "sign.yml"
	if app == "desktop-publish" {
		file = "store.yml"
	}
	return repository{
		Org: "hanzo", App: app, OwnerID: "100", RepositoryID: "200",
		JobWorkflowRef: releaseTestRepo + "/.github/workflows/" + file + "@refs/heads/main",
		JobWorkflowSHA: strings.Repeat("a", 40),
		Environment:    app,
		EventName:      "workflow_dispatch",
	}
}

func testReleaseClaims(r repository) assertionClaims {
	now := nowFunc().Truncate(time.Second)
	return assertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    githubIssuer,
			Subject:   "repo:hanzoai@100/desktop@200:environment:" + r.Environment,
			Audience:  jwt.ClaimStrings{audience()},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			ID:        "unique-job-token",
		},
		RepositoryOwner: "hanzoai", Repository: releaseTestRepo,
		RepositoryOwnerID: r.OwnerID, RepositoryID: r.RepositoryID,
		Ref: "refs/heads/main", EventName: r.EventName, Environment: r.Environment,
		WorkflowRef:    releaseTestRepo + "/.github/workflows/release.yml@refs/heads/main",
		JobWorkflowRef: r.JobWorkflowRef, JobWorkflowSHA: r.JobWorkflowSHA,
	}
}

func signReleaseClaims(t *testing.T, c assertionClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "release-key"
	s, err := tok.SignedString(sharedKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWorkloadReleaseExchange(t *testing.T) {
	gh := newGitHub(t, "release-key")
	gh.trust(t, nil)
	sign := testReleasePolicy("desktop-sign")
	publish := testReleasePolicy("desktop-publish")
	trustRepos(t, map[string]repository{
		"hanzoai": {Org: "hanzo", App: "ci", OwnerID: "100"},
		releaseTestRepo + "@environment:desktop-sign":    sign,
		releaseTestRepo + "@environment:desktop-publish": publish,
	})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-ci")
	serviceApp(t, db, "hanzo-desktop-sign")
	seedApp(t, db, appOpts{clientID: "hanzo-desktop-publish", secret: "unused", grants: []string{grantTypeAssertion}})

	c := testReleaseClaims(sign)
	for name, alter := range map[string]func(*assertionClaims){
		"owner": func(c *assertionClaims) {
			c.Subject = "repo:hanzoai/desktop:environment:desktop-sign"
			c.RepositoryOwnerID = "900"
		},
		"repo": func(c *assertionClaims) {
			c.Subject = "repo:hanzoai/desktop:environment:desktop-sign"
			c.RepositoryID = "900"
		},
		"subject":     func(c *assertionClaims) { c.Subject = "repo:hanzoai/desktop:ref:refs/heads/main" },
		"ref":         func(c *assertionClaims) { c.Ref = "refs/heads/other" },
		"caller":      func(c *assertionClaims) { c.WorkflowRef = releaseTestRepo + "/.github/workflows/build.yml@refs/heads/main" },
		"workflow":    func(c *assertionClaims) { c.JobWorkflowRef = publish.JobWorkflowRef },
		"sha":         func(c *assertionClaims) { c.JobWorkflowSHA = strings.Repeat("b", 40) },
		"missing sha": func(c *assertionClaims) { c.JobWorkflowSHA = "" },
		"environment": func(c *assertionClaims) { c.Environment = "staging" },
		"missing env": func(c *assertionClaims) { c.Environment = "" },
		"event":       func(c *assertionClaims) { c.EventName = "pull_request_target" },
		"jti":         func(c *assertionClaims) { c.ID = "" },
		"iat":         func(c *assertionClaims) { c.IssuedAt = nil },
		"future":      func(c *assertionClaims) { c.IssuedAt = jwt.NewNumericDate(nowFunc().Add(time.Minute)) },
		"overlong":    func(c *assertionClaims) { c.ExpiresAt = jwt.NewNumericDate(c.IssuedAt.Add(301 * time.Second)) },
		"clock skew":  func(c *assertionClaims) { c.ExpiresAt = jwt.NewNumericDate(nowFunc().Add(-time.Second)) },
		"audience":    func(c *assertionClaims) { c.Audience = append(c.Audience, "other") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			alter(&bad)
			status, tok := present(t, app, signReleaseClaims(t, bad), url.Values{"client_id": {"hanzo-desktop-sign"}})
			if (status != 400 && status != 403) || tok["access_token"] != nil {
				t.Fatalf("invalid release accepted or unexpected status %d", status)
			}
		})
	}

	signed := signReleaseClaims(t, c)
	for _, args := range []url.Values{
		{"client_id": {"hanzo-desktop-publish"}},
		{"resource": {"untrusted"}},
	} {
		if status, _ := present(t, app, signed, args); status != 400 && status != 403 {
			t.Fatalf("unexpected release parameters returned %d", status)
		}
	}
	status, tok := present(t, app, signed, nil)
	if status != 200 {
		t.Fatalf("release returned %d, error %v", status, tok["error"])
	}
	claims, err := verifyToken(context.Background(), db, tok["access_token"].(string))
	if err != nil || claims.Azp != "hanzo-desktop-sign" {
		t.Fatalf("verifying signing token: %v", err)
	}
	if ttl, ok := tok["expires_in"].(float64); !ok || ttl <= 0 || ttl > 300 || tok["refresh_token"] != nil {
		t.Fatalf("unexpected release TTL %v or refresh token", tok["expires_in"])
	}
	if status, _ := present(t, app, signed, nil); status != 400 {
		t.Fatalf("replay status = %d, want 400", status)
	}
	other := testReleaseClaims(publish)
	if status, _ := present(t, app, signReleaseClaims(t, other), nil); status != 400 {
		t.Fatalf("same jti used across roles returned %d, want 400", status)
	}
	other.ID = "fresh"
	status, tok = present(t, app, signReleaseClaims(t, other), nil)
	if status != 200 {
		t.Fatalf("publish returned %d", status)
	}
	claims, err = verifyToken(context.Background(), db, tok["access_token"].(string))
	if err != nil || claims.Azp != "hanzo-desktop-publish" {
		t.Fatalf("verifying publish token: %v", err)
	}
}

func TestWorkloadReleasePolicyFailsClosed(t *testing.T) {
	key := releaseTestRepo + "@environment:desktop-sign"
	r := testReleasePolicy("desktop-sign")
	if !r.validReleasePolicy(key) {
		t.Fatal("expected valid policy")
	}
	for _, badKey := range []string{"hanzoai", releaseTestRepo, releaseTestRepo + "@refs/heads/main", releaseTestRepo + "@environment:desktop-publish"} {
		if r.validReleasePolicy(badKey) {
			t.Fatalf("accepted %q", badKey)
		}
	}
	for _, change := range []func(*repository){
		func(p *repository) { p.OwnerID = "" },
		func(p *repository) { p.RepositoryID = "*" },
		func(p *repository) { p.EventName = "pull_request" },
		func(p *repository) { p.Environment = "" },
		func(p *repository) { p.JobWorkflowRef = "" },
		func(p *repository) { p.JobWorkflowSHA = "main" },
		func(p *repository) { p.JobWorkflowRef = releaseTestRepo + "/.github/workflows/sign.yml@" + strings.Repeat("b", 40) },
	} {
		bad := r
		change(&bad)
		trustRepos(t, map[string]repository{key: bad})
		if _, err := repositories(); err == nil {
			t.Fatal("accepted invalid release binding")
		}
	}
}

func TestWorkloadReleaseRejectsAlternativeCredentials(t *testing.T) {
	c := newCluster(t, "cluster-key")
	c.trust(t, map[string]string{"hanzo:desktop-sign": "hanzo"})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-desktop-sign")
	status, _ := present(t, app, c.assertion(t, "cluster-key", "system:serviceaccount:hanzo:desktop-sign", audience(), time.Hour), nil)
	if status != 403 {
		t.Fatalf("Kubernetes assertion returned %d", status)
	}
	resp, _ := do(t, app, formReq("POST", PathToken, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"hanzo-desktop-sign"},
		"client_secret": {"a-secret-the-pod-never-holds"},
	}))
	if resp.StatusCode != 400 {
		t.Fatalf("client_credentials returned %d", resp.StatusCode)
	}
}

func TestWorkloadReleaseAtomicJTI(t *testing.T) {
	_, db := newServer(t)
	c := testReleaseClaims(testReleasePolicy("desktop-sign"))
	type result struct {
		won bool
		err error
	}
	const workers = 8
	results := make(chan result, workers)
	start := make(chan struct{})
	for range workers {
		go func() {
			<-start
			ok, err := consumeReleaseAssertion(context.Background(), db, &c)
			results <- result{ok, err}
		}()
	}
	close(start)
	winners := 0
	for range workers {
		r := <-results
		if r.err != nil {
			t.Errorf("claim jti: %v", r.err)
		}
		if r.won {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("jti winners = %d, want one", winners)
	}
}
