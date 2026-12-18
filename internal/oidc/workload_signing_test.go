// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/iam/pkg/schema"
)

const (
	testSignOwnerID   = "76520960"
	testSignRepoID    = "987654321"
	testSignRepo      = "hanzoai/iam"
	testSignRef       = "refs/tags/v1.4.2"
	testSignSHA       = "0123456789abcdef0123456789abcdef01234567"
	testSignWFRef     = "hanzoai/iam/.github/workflows/release-sign.yml@refs/tags/v1.4.2"
	testSignWFSHA     = "abcdef0123456789abcdef0123456789abcdef01"
	testSignCallerRef = "hanzoai/iam/.github/workflows/release.yml@refs/tags/v1.4.2"
	testSignCallerSHA = "fedcba9876543210fedcba9876543210fedcba98"
	testSignEnv       = "release-signing"
	testSignEvent     = "release"
)

// signingClaims builds a valid production release-signing GitHub Actions OIDC
// claim set that individual tests can mutate one field at a time to prove every
// invariant fails closed.
func signingClaims(t *testing.T, jti string) assertionClaims {
	t.Helper()
	now := nowFunc()
	return assertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    githubIssuer,
			Subject:   "repo:" + testSignRepo + ":environment:" + testSignEnv,
			Audience:  jwt.ClaimStrings{audience()},
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now.Add(-10 * time.Second)),
			NotBefore: jwt.NewNumericDate(now.Add(-10 * time.Second)),
			ExpiresAt: jwt.NewNumericDate(now.Add(4 * time.Minute)),
		},
		RepositoryOwner:   "hanzoai",
		RepositoryOwnerID: testSignOwnerID,
		Repository:        testSignRepo,
		RepositoryID:      testSignRepoID,
		Ref:               testSignRef,
		RefProtected:      "true",
		SHA:               testSignSHA,
		EventName:         testSignEvent,
		Environment:       testSignEnv,
		JobWorkflowRef:    testSignWFRef,
		JobWorkflowSHA:    testSignWFSHA,
		WorkflowRef:       testSignCallerRef,
		WorkflowSHA:       testSignCallerSHA,
	}
}

func (c *fakeCluster) signClaims(t *testing.T, kid string, claims assertionClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(sharedKey(t))
	if err != nil {
		t.Fatalf("sign assertion claims: %v", err)
	}
	return s
}

func signingRepoPolicy() repository {
	return repository{
		Org:                 "hanzo",
		App:                 "release-signer",
		OwnerID:             testSignOwnerID,
		RepositoryID:        testSignRepoID,
		Signing:             true,
		JobWorkflowRefs:     []string{"hanzoai/iam/.github/workflows/release-sign.yml@refs/tags/v*"},
		JobWorkflowSHAs:     []string{testSignWFSHA},
		WorkflowRefs:        []string{"hanzoai/iam/.github/workflows/release.yml@refs/tags/v*"},
		WorkflowSHAs:        []string{testSignCallerSHA},
		Refs:                []string{"refs/tags/v*"},
		RequireRefProtected: true,
		Environments:        []string{testSignEnv},
		EventNames:          []string{"release", "workflow_dispatch"},
	}
}

func TestWorkload_signingHappyPathAndClampedTTL(t *testing.T) {
	gh := newGitHub(t, "gh-sign-1")
	gh.trust(t, nil)
	trustRepos(t, map[string]repository{testSignRepo: signingRepoPolicy()})
	app, db := newServer(t)
	// seedApp sets ExpireInHours = 1 (3600s); signing principal MUST clamp to <= 300s.
	serviceApp(t, db, "hanzo-release-signer")

	assertion := gh.signClaims(t, "gh-sign-1", signingClaims(t, "jti-happy-1"))
	status, tok := present(t, app, assertion, nil)
	if status != 200 {
		t.Fatalf("status = %d; body=%v", status, tok)
	}
	expiresIn, _ := tok["expires_in"].(float64)
	if expiresIn != 300 {
		t.Fatalf("expires_in = %v, want 300 (server-clamped 5m ceiling)", expiresIn)
	}
	access, _ := tok["access_token"].(string)
	claims, err := verifyToken(context.Background(), db, access)
	if err != nil {
		t.Fatalf("minted signing token does not verify: %v", err)
	}
	if claims.Owner != "hanzo" || claims.Azp != "hanzo-release-signer" || claims.Type != schema.Program {
		t.Errorf("owner/azp/type = %q/%q/%q, want hanzo/hanzo-release-signer/%q", claims.Owner, claims.Azp, claims.Type, schema.Program)
	}
	if got := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time); got != signingMaxTTL {
		t.Errorf("JWT lifetime = %v, want %v", got, signingMaxTTL)
	}

	// Narrower requested lifetime (<= 300s) is honoured.
	assertion2 := gh.signClaims(t, "gh-sign-1", signingClaims(t, "jti-happy-2"))
	status, tok = present(t, app, assertion2, url.Values{"lifetime": {"120"}})
	if status != 200 {
		t.Fatalf("narrowed lifetime: status = %d; body=%v", status, tok)
	}
	if got, _ := tok["expires_in"].(float64); got != 120 {
		t.Errorf("narrowed expires_in = %v, want 120", got)
	}

	// Configured max_ttl_seconds < 300 clamps even further.
	tight := signingRepoPolicy()
	tight.MaxTTLSeconds = 180
	trustRepos(t, map[string]repository{testSignRepo: tight})
	assertion3 := gh.signClaims(t, "gh-sign-1", signingClaims(t, "jti-happy-3"))
	status, tok = present(t, app, assertion3, nil)
	if status != 200 {
		t.Fatalf("tight max_ttl_seconds: status = %d; body=%v", status, tok)
	}
	if got, _ := tok["expires_in"].(float64); got != 180 {
		t.Errorf("tight expires_in = %v, want 180", got)
	}
}

func TestWorkload_signingEnforcesImmutableRepoAndOwnerIDs(t *testing.T) {
	gh := newGitHub(t, "gh-sign-ids")
	gh.trust(t, nil)
	trustRepos(t, map[string]repository{testSignRepo: signingRepoPolicy()})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")

	cases := []struct {
		name   string
		mutate func(*assertionClaims)
	}{
		{
			name:   "missing_repository_id",
			mutate: func(c *assertionClaims) { c.RepositoryID = "" },
		},
		{
			name:   "mismatched_repository_id_rename_hijack",
			mutate: func(c *assertionClaims) { c.RepositoryID = "111222333" },
		},
		{
			name:   "missing_repository_owner_id",
			mutate: func(c *assertionClaims) { c.RepositoryOwnerID = "" },
		},
		{
			name:   "mismatched_repository_owner_id_org_hijack",
			mutate: func(c *assertionClaims) { c.RepositoryOwnerID = "99999999" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := signingClaims(t, "jti-id-"+tc.name)
			tc.mutate(&cl)
			status, tok := present(t, app, gh.signClaims(t, "gh-sign-ids", cl), nil)
			if status != 403 || tok["error"] != "unauthorized_client" {
				t.Fatalf("status/error = %d/%v, want 403 unauthorized_client (body=%v)", status, tok["error"], tok)
			}
		})
	}
	if rows := auditRows(t, db, schema.ActionWorkloadToken); len(rows) != 0 {
		t.Fatalf("audit rows = %d for rejected IDs, want 0", len(rows))
	}
}

func TestWorkload_signingEnforcesWorkflowIdentityAndImmutableSHA(t *testing.T) {
	gh := newGitHub(t, "gh-sign-wf")
	gh.trust(t, nil)
	trustRepos(t, map[string]repository{testSignRepo: signingRepoPolicy()})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")

	cases := []struct {
		name   string
		mutate func(*assertionClaims)
	}{
		{
			name:   "missing_job_workflow_ref",
			mutate: func(c *assertionClaims) { c.JobWorkflowRef = "" },
		},
		{
			name: "unapproved_job_workflow_ref_file",
			mutate: func(c *assertionClaims) {
				c.JobWorkflowRef = "hanzoai/iam/.github/workflows/ci.yml@refs/tags/v1.4.2"
			},
		},
		{
			name: "unapproved_job_workflow_ref_branch",
			mutate: func(c *assertionClaims) {
				c.JobWorkflowRef = "hanzoai/iam/.github/workflows/release-sign.yml@refs/heads/attacker"
			},
		},
		{
			name:   "missing_job_workflow_sha",
			mutate: func(c *assertionClaims) { c.JobWorkflowSHA = "" },
		},
		{
			name:   "malformed_job_workflow_sha",
			mutate: func(c *assertionClaims) { c.JobWorkflowSHA = "not-a-sha" },
		},
		{
			name: "unapproved_job_workflow_sha",
			mutate: func(c *assertionClaims) {
				c.JobWorkflowSHA = "1111111111111111111111111111111111111111"
			},
		},
		{
			name: "unapproved_caller_workflow_ref",
			mutate: func(c *assertionClaims) {
				c.WorkflowRef = "hanzoai/iam/.github/workflows/other.yml@refs/tags/v1.4.2"
			},
		},
		{
			name:   "missing_caller_workflow_sha",
			mutate: func(c *assertionClaims) { c.WorkflowSHA = "" },
		},
		{
			name:   "missing_commit_sha",
			mutate: func(c *assertionClaims) { c.SHA = "" },
		},
		{
			name:   "malformed_commit_sha_uppercase_or_short",
			mutate: func(c *assertionClaims) { c.SHA = "0123456789ABCDEF" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := signingClaims(t, "jti-wf-"+tc.name)
			tc.mutate(&cl)
			status, tok := present(t, app, gh.signClaims(t, "gh-sign-wf", cl), nil)
			if status != 403 || tok["error"] != "unauthorized_client" {
				t.Fatalf("status/error = %d/%v, want 403 unauthorized_client (body=%v)", status, tok["error"], tok)
			}
		})
	}
	if rows := auditRows(t, db, schema.ActionWorkloadToken); len(rows) != 0 {
		t.Fatalf("audit rows = %d for rejected workflows, want 0", len(rows))
	}
}

func TestWorkload_signingEnforcesRefEnvironmentAndEventAllowlist(t *testing.T) {
	gh := newGitHub(t, "gh-sign-env")
	gh.trust(t, nil)
	// Also configure a broad non-signing org fallback to prove a failing signing
	// repo entry fails closed and NEVER falls through to the org fallback.
	trustRepos(t, map[string]repository{
		testSignRepo: signingRepoPolicy(),
		"hanzoai":    {Org: "hanzo", App: "ci", OwnerID: testSignOwnerID},
	})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")
	serviceApp(t, db, "hanzo-ci")

	cases := []struct {
		name   string
		mutate func(*assertionClaims)
	}{
		{
			name:   "disallowed_event_pull_request",
			mutate: func(c *assertionClaims) { c.EventName = "pull_request" },
		},
		{
			name:   "disallowed_event_pull_request_target",
			mutate: func(c *assertionClaims) { c.EventName = "pull_request_target" },
		},
		{
			name:   "disallowed_event_push_not_in_allowlist",
			mutate: func(c *assertionClaims) { c.EventName = "push" },
		},
		{
			name:   "missing_event_name",
			mutate: func(c *assertionClaims) { c.EventName = "" },
		},
		{
			name:   "missing_environment",
			mutate: func(c *assertionClaims) { c.Environment = "" },
		},
		{
			name:   "wrong_environment",
			mutate: func(c *assertionClaims) { c.Environment = "staging" },
		},
		{
			name:   "unprotected_ref",
			mutate: func(c *assertionClaims) { c.RefProtected = "false" },
		},
		{
			name:   "unapproved_ref_branch",
			mutate: func(c *assertionClaims) { c.Ref = "refs/heads/feature-x" },
		},
		{
			name:   "pr_ref_rejected",
			mutate: func(c *assertionClaims) { c.Ref = "refs/pull/42/merge" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := signingClaims(t, "jti-env-"+tc.name)
			tc.mutate(&cl)
			status, tok := present(t, app, gh.signClaims(t, "gh-sign-env", cl), nil)
			if status != 403 || tok["error"] != "unauthorized_client" {
				t.Fatalf("status/error = %d/%v, want 403 unauthorized_client (body=%v)", status, tok["error"], tok)
			}
		})
	}
	if rows := auditRows(t, db, schema.ActionWorkloadToken); len(rows) != 0 {
		t.Fatalf("audit rows = %d for rejected ref/env/event, want 0", len(rows))
	}
}

func TestWorkload_signingEnforcesStrictIssuerAudienceAndLifetime(t *testing.T) {
	gh := newGitHub(t, "gh-sign-aud")
	gh.trust(t, nil)
	pol := signingRepoPolicy()
	pol.Audience = "https://hanzo.id/signing"
	trustRepos(t, map[string]repository{
		testSignRepo: pol,
		"hanzo-apps": {Org: "hanzo", App: "ci", OwnerID: "200"},
	})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")
	serviceApp(t, db, "hanzo-ci")

	t.Run("exact_dedicated_signing_audience_succeeds", func(t *testing.T) {
		cl := signingClaims(t, "jti-aud-ok")
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing"}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 200 {
			t.Fatalf("status = %d; body=%v", status, tok)
		}
	})

	t.Run("general_iam_audience_rejected_on_pinned_signing_mapping", func(t *testing.T) {
		cl := signingClaims(t, "jti-aud-general")
		cl.Audience = jwt.ClaimStrings{audience()}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("multi_audience_token_rejected_on_signing_mapping", func(t *testing.T) {
		cl := signingClaims(t, "jti-aud-multi")
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing", "https://other.example"}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("missing_audience_rejected", func(t *testing.T) {
		cl := signingClaims(t, "jti-aud-empty")
		cl.Audience = nil
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("non_signing_repo_cannot_spend_signing_audience", func(t *testing.T) {
		status, tok := present(t, app, gh.run(t, "gh-sign-aud", "hanzo-apps/ai", "refs/heads/main", "200", "https://hanzo.id/signing"), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("missing_issuer_rejected", func(t *testing.T) {
		cl := signingClaims(t, "jti-iss-empty")
		cl.Issuer = ""
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing"}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("requested_lifetime_over_300s_rejected", func(t *testing.T) {
		cl := signingClaims(t, "jti-ttl-over")
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing"}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), url.Values{"lifetime": {"301"}})
		if status != 400 || tok["error"] != "invalid_request" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_request (body=%v)", status, tok["error"], tok)
		}
	})

	t.Run("requested_ttl_alias_over_300s_rejected", func(t *testing.T) {
		cl := signingClaims(t, "jti-ttl-alias")
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing"}
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), url.Values{"ttl": {"600"}})
		if status != 400 || tok["error"] != "invalid_request" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_request (body=%v)", status, tok["error"], tok)
		}
	})

	t.Run("signing_assertion_with_1h_expiry_rejected", func(t *testing.T) {
		now := nowFunc()
		cl := signingClaims(t, "jti-exp-1h")
		cl.Audience = jwt.ClaimStrings{"https://hanzo.id/signing"}
		cl.ExpiresAt = jwt.NewNumericDate(now.Add(time.Hour))
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-aud", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("status/error = %d/%v, want 400 invalid_grant (body=%v)", status, tok["error"], tok)
		}
	})
}

func TestWorkload_signingJTIReplayConcurrent(t *testing.T) {
	gh := newGitHub(t, "gh-sign-jti")
	gh.trust(t, nil)
	trustRepos(t, map[string]repository{testSignRepo: signingRepoPolicy()})
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")

	t.Run("missing_jti_rejected", func(t *testing.T) {
		cl := signingClaims(t, "")
		status, tok := present(t, app, gh.signClaims(t, "gh-sign-jti", cl), nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("missing jti: status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
	})

	t.Run("concurrent_16_same_jti_exactly_one_succeeds", func(t *testing.T) {
		logs := captureWorkloadLogs(t)
		assertion := gh.signClaims(t, "gh-sign-jti", signingClaims(t, "jti-race-0001"))

		const N = 16
		var wins int64
		var replays int64
		var unexpected int64
		var wg sync.WaitGroup
		start := make(chan struct{})

		for i := 0; i < N; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				form := url.Values{
					"grant_type": {grantTypeAssertion},
					"assertion":  {assertion},
				}
				resp, body := do(t, app, formReq("POST", PathToken, form))
				var m map[string]any
				if err := json.Unmarshal(body, &m); err != nil {
					atomic.AddInt64(&unexpected, 1)
					return
				}
				switch resp.StatusCode {
				case 200:
					if tok, _ := m["access_token"].(string); tok != "" {
						atomic.AddInt64(&wins, 1)
						return
					}
					atomic.AddInt64(&unexpected, 1)
				case 400:
					desc, _ := m["error_description"].(string)
					if m["error"] == "invalid_grant" && strings.Contains(desc, "replay") {
						atomic.AddInt64(&replays, 1)
						return
					}
					atomic.AddInt64(&unexpected, 1)
				default:
					atomic.AddInt64(&unexpected, 1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if wins != 1 || replays != N-1 || unexpected != 0 {
			t.Fatalf("concurrent N=%d same-jti results: wins=%d replays=%d unexpected=%d; want wins=1 replays=%d unexpected=0",
				N, wins, replays, unexpected, N-1)
		}
		// Sequential replay after the race must also fail.
		status, tok := present(t, app, assertion, nil)
		if status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("sequential replay: status/error = %d/%v, want 400 invalid_grant", status, tok["error"])
		}
		// Audit log must show exactly 1 minted token.
		if rows := auditRows(t, db, schema.ActionWorkloadToken); len(rows) != 1 {
			t.Fatalf("audit rows = %d, want exactly 1", len(rows))
		}
		// Logs must report jti_replay and never leak the raw JWT.
		out := logs.String()
		if !strings.Contains(out, `"reason":"jti_replay"`) {
			t.Errorf("log missing reason=jti_replay: %s", out)
		}
		if strings.Contains(out, assertion) {
			t.Errorf("log leaked raw JWT assertion")
		}
	})

	t.Run("distinct_jti_succeeds", func(t *testing.T) {
		assertion := gh.signClaims(t, "gh-sign-jti", signingClaims(t, "jti-race-0002"))
		status, tok := present(t, app, assertion, nil)
		if status != 200 {
			t.Fatalf("distinct jti: status = %d; body=%v", status, tok)
		}
	})
}

func TestWorkload_jtiReplayTTLEvictionAndReclaim(t *testing.T) {
	db := openTestDB(t)
	ctx := tctx()
	base := time.Now().UTC().Truncate(time.Second)

	// Claim an already-short-lived jti and a long-lived jti.
	if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-short", "repo:hanzoai/iam:ref:refs/tags/v1.0.0", base.Add(30*time.Second), base); err != nil {
		t.Fatalf("claim short jti: %v", err)
	}
	if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-live", "repo:hanzoai/iam:ref:refs/tags/v1.0.0", base.Add(10*time.Minute), base); err != nil {
		t.Fatalf("claim live jti: %v", err)
	}
	// Immediate replay fails.
	if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-short", "repo:hanzoai/iam:ref:refs/tags/v1.0.0", base.Add(30*time.Second), base); err == nil {
		t.Fatal("immediate replay of jti-short succeeded, want errAssertionReplayed")
	}
	// Different issuer with the same jti is domain-separated and succeeds.
	if err := claimWorkloadJTI(ctx, db, "https://other.issuer.example", "jti-short", "sub", base.Add(30*time.Second), base); err != nil {
		t.Fatalf("same jti under different issuer failed: %v", err)
	}

	// After jti-short expires, purge evicts expired entries and keeps live ones.
	later := base.Add(2 * time.Minute)
	purged, err := purgeWorkloadJTIs(ctx, db, later, 50)
	if err != nil {
		t.Fatalf("purgeWorkloadJTIs: %v", err)
	}
	if purged != 2 {
		t.Fatalf("purged = %d, want 2 (both expired issuers for jti-short)", purged)
	}
	// Live entry must still reject replay.
	if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-live", "repo:hanzoai/iam:ref:refs/tags/v1.0.0", base.Add(10*time.Minute), later); err == nil {
		t.Fatal("live jti-live was evicted prematurely")
	}

	// Unswept expired entry can be reclaimed atomically with at most 1 winner across N=16 goroutines.
	if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-reclaim", "sub", base.Add(30*time.Second), base); err != nil {
		t.Fatalf("seed reclaim jti: %v", err)
	}
	const N = 16
	var wins int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := claimWorkloadJTI(ctx, db, githubIssuer, "jti-reclaim", "sub", later.Add(5*time.Minute), later); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins != 1 {
		t.Fatalf("concurrent expired-row reclaim produced %d winners, want exactly 1", wins)
	}
}

func TestWorkload_refusesUnsafeSigningRepositoryConfig(t *testing.T) {
	gh := newGitHub(t, "gh-sign-cfg")
	gh.trust(t, nil)
	app, db := newServer(t)
	serviceApp(t, db, "hanzo-release-signer")
	assertion := gh.signClaims(t, "gh-sign-cfg", signingClaims(t, "jti-cfg"))

	with := func(mutate func(*repository)) map[string]repository {
		r := signingRepoPolicy()
		mutate(&r)
		return map[string]repository{testSignRepo: r}
	}

	badConfigs := []struct {
		name string
		cfg  map[string]repository
	}{
		{
			name: "org_wide_signing_forbidden",
			cfg:  map[string]repository{"hanzoai": signingRepoPolicy()},
		},
		{
			name: "missing_repository_id",
			cfg:  with(func(r *repository) { r.RepositoryID = "" }),
		},
		{
			name: "non_numeric_repository_id",
			cfg:  with(func(r *repository) { r.RepositoryID = "iam" }),
		},
		{
			name: "missing_job_workflow_refs",
			cfg:  with(func(r *repository) { r.JobWorkflowRefs = nil }),
		},
		{
			name: "wildcard_in_workflow_path",
			cfg:  with(func(r *repository) { r.JobWorkflowRefs = []string{"hanzoai/iam/.github/workflows/*@refs/tags/v*"} }),
		},
		{
			name: "missing_environments",
			cfg:  with(func(r *repository) { r.Environments = nil }),
		},
		{
			name: "missing_event_names",
			cfg:  with(func(r *repository) { r.EventNames = nil }),
		},
		{
			name: "pull_request_in_signing_events",
			cfg:  with(func(r *repository) { r.EventNames = []string{"pull_request"} }),
		},
		{
			name: "pull_request_target_in_signing_events",
			cfg:  with(func(r *repository) { r.EventNames = []string{"release", "pull_request_target"} }),
		},
		{
			name: "missing_release_refs",
			cfg:  with(func(r *repository) { r.Refs = nil }),
		},
		{
			name: "broad_branch_wildcard_refs_heads_star",
			cfg:  with(func(r *repository) { r.Refs = []string{"refs/heads/*"} }),
		},
		{
			name: "pr_ref_in_refs",
			cfg:  with(func(r *repository) { r.Refs = []string{"refs/pull/*"} }),
		},
		{
			name: "max_ttl_over_300s",
			cfg:  with(func(r *repository) { r.MaxTTLSeconds = 301 }),
		},
		{
			name: "invalid_job_workflow_sha",
			cfg:  with(func(r *repository) { r.JobWorkflowSHAs = []string{"not-hex"} }),
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			trustRepos(t, tc.cfg)
			status, tok := present(t, app, assertion, nil)
			if status != 500 || tok["error"] != "server_error" {
				t.Fatalf("status/error = %d/%v, want 500 server_error (body=%v)", status, tok["error"], tok)
			}
		})
	}
}
