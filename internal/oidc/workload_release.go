// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"regexp"
	"strings"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// These clients cannot be reached through a plain account, ref, Kubernetes
// service account or client secret, even when no release policy is configured.
func releasePrincipal(id string) bool {
	return id == "hanzo-desktop-sign" || id == "hanzo-desktop-publish"
}

var (
	releaseID   = regexp.MustCompile(`^[1-9][0-9]*$`)
	releaseRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseFile = regexp.MustCompile(`^[A-Za-z0-9_-]+[A-Za-z0-9_.-]*\.ya?ml$`)
	releaseSHA  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Each release entry binds one environment to one reusable workflow. For a
// local workflow the ref is a branch and job_workflow_sha pins its code. For
// an explicit @SHA call, both claims must carry the same immutable revision.
// This pin identifies the trusted job, independently of the artifact it signs.
func (r repository) validReleasePolicy(key string) bool {
	repo, env, ok := strings.Cut(key, "@environment:")
	if !ok || !releaseRepo.MatchString(repo) || r.Org != "hanzo" ||
		!releasePrincipal(r.Org+"-"+r.App) || r.App != env || r.Environment != env ||
		!releaseID.MatchString(r.OwnerID) || !releaseID.MatchString(r.RepositoryID) ||
		r.EventName != "workflow_dispatch" || !releaseSHA.MatchString(r.JobWorkflowSHA) ||
		r.JobWorkflowSHA == strings.Repeat("0", 40) {
		return false
	}
	path, ref, ok := strings.Cut(r.JobWorkflowRef, "@")
	file, local := strings.CutPrefix(path, repo+"/.github/workflows/")
	return ok && local && releaseFile.MatchString(file) &&
		(ref == "refs/heads/main" || ref == r.JobWorkflowSHA)
}

func (r repository) matchesRelease(c *assertionClaims) bool {
	// A trusted reusable job must not sign artifacts supplied by a different
	// caller workflow in the same repository.
	return c.Issuer == githubIssuer && c.RepositoryOwnerID == r.OwnerID &&
		c.WorkflowRef == c.Repository+"/.github/workflows/release.yml@refs/heads/main" &&
		c.RepositoryID == r.RepositoryID && c.Environment == r.Environment &&
		c.EventName == r.EventName && c.JobWorkflowRef == r.JobWorkflowRef &&
		c.JobWorkflowSHA == r.JobWorkflowSHA && c.Ref == "refs/heads/main" &&
		strings.HasSuffix(c.Subject, ":environment:"+r.Environment)
}

// Unlike ordinary workload credentials, both the source JWT and its derived
// token have a hard five-minute ceiling. JWT verification already checked aud.
func releaseLifetime(c *assertionClaims, now time.Time) time.Duration {
	if c.IssuedAt == nil || c.ExpiresAt == nil || c.IssuedAt.Time.After(now) ||
		!c.ExpiresAt.Time.After(now) || c.ExpiresAt.Time.Sub(c.IssuedAt.Time) > 5*time.Minute ||
		strings.TrimSpace(c.ID) == "" || len(c.ID) > 256 || len(c.Audience) != 1 {
		return 0
	}
	return c.ExpiresAt.Time.Sub(now)
}

// Claim the issuer's jti once across all IAM replicas. PersistToken and
// CreateCtx both upsert, so use the backend's atomic insert. A consumed
// FederationState is never redeemable as a browser login and the existing
// expiry sweep collects it. Keep it through verifier clock skew. On any
// downstream error the job must acquire a fresh assertion.
func consumeReleaseAssertion(ctx context.Context, db orm.DB, c *assertionClaims) (bool, error) {
	row := orm.New[schema.FederationState](db)
	row.Owner = "workload"
	row.Name = "jti-" + hashToken(c.Issuer+"\x00"+c.ID)
	row.SetId(row.Owner + "/" + row.Name)
	row.Used = true
	row.ExpireIn = c.ExpiresAt.Time.Add(assertionLeeway).Unix()
	return db.CreateIfAbsent(ctx, row.Key(), row)
}
