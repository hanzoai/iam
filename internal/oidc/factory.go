// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
)

const factoryIssuer = "https://factory.hanzo.ai"
const factoryMain = "refs/heads/main"

var (
	factoryName     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	errFactoryProof = errors.New("IAM: invalid Factory release proof")
)

// FactoryReleasePolicy is an operator's binding for one protected-main job.
// Repository is the short name under hanzoai. Pin the dedicated public key
// independently of the assertion. Never populate this policy from a request.
type FactoryReleasePolicy struct {
	PublicKey             policy.JWK
	Repository            string
	OwnerID, RepositoryID int64
	BuildCommit           string
}

// FactoryRelease identifies the consumed job for auditing. This receipt is
// not a bearer credential. It conveys no IAM role, KMS or signing privileges.
type FactoryRelease struct {
	Repository, Revision                               string
	JobID, RunID, TaskID, RunnerID, AttemptID, Attempt string
}

type factoryClaims struct {
	assertionClaims
	Job       string `json:"job"`
	JobID     string `json:"job_id"`
	RunID     string `json:"run_id"`
	Attempt   string `json:"run_attempt"`
	AttemptID string `json:"run_attempt_id"`
	TaskID    string `json:"task_id"`
	RunnerID  string `json:"runner_id"`
}

func factoryObjectID(s string) bool {
	return isGitSHA(s) && strings.Trim(s, "0") != ""
}

func (p FactoryReleasePolicy) accepts(c *factoryClaims, rev string) bool {
	for _, id := range []string{c.JobID, c.RunID, c.Attempt, c.AttemptID, c.TaskID, c.RunnerID} {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || n <= 0 || id != strconv.FormatInt(n, 10) {
			return false
		}
	}
	repo := "hanzoai/" + p.Repository
	sub := fmt.Sprintf("repo:hanzoai@%d/%s@%d:ref:%s:run:%s:attempt:%s:job:%s:task:%s",
		p.OwnerID, p.Repository, p.RepositoryID, factoryMain, c.RunID, c.Attempt, c.JobID, c.TaskID)
	jti := fmt.Sprintf("factory:%d:%s:%s:%s:%s", p.RepositoryID, c.RunID, c.AttemptID, c.JobID, c.TaskID)
	return c.Subject == sub && c.ID == jti && len(c.Audience) == 1 &&
		c.RepositoryOwner == "hanzoai" && c.RepositoryOwnerID == strconv.FormatInt(p.OwnerID, 10) &&
		c.Repository == repo && c.RepositoryID == strconv.FormatInt(p.RepositoryID, 10) &&
		c.Ref == factoryMain && c.RefProtected == "true" && c.EventName == "push" &&
		c.Environment == "" && c.SHA == rev && c.WorkflowSHA == rev &&
		c.WorkflowRef == repo+"/.hanzo/workflows/cicd.yml@"+factoryMain &&
		c.Job == "cicd" && c.JobWorkflowSHA == p.BuildCommit &&
		c.JobWorkflowRef == "hanzoai/ci/.github/workflows/build.yml@"+p.BuildCommit &&
		c.IssuedAt != nil && c.NotBefore != nil && c.ExpiresAt != nil &&
		c.NotBefore.Equal(c.IssuedAt.Time) && c.ExpiresAt.Equal(c.IssuedAt.Add(time.Minute))
}

// ConsumeFactoryRelease authenticates one job at a revision independently
// resolved from protected main. Check the proposed operation and recipe before
// consuming the proof. The embedding IAM service must use its shared database.
// This is separate from the OAuth assertion exchange, which mints app tokens.
func ConsumeFactoryRelease(ctx context.Context, db orm.DB, p FactoryReleasePolicy, rev, raw string) (*FactoryRelease, error) {
	if db == nil || len(raw) == 0 || len(raw) > 12<<10 ||
		p.OwnerID <= 0 || p.RepositoryID <= 0 || !factoryName.MatchString(p.Repository) ||
		strings.Contains(p.Repository, "..") || p.Repository == "ci" ||
		!factoryObjectID(rev) || !factoryObjectID(p.BuildCommit) ||
		!factoryName.MatchString(p.PublicKey.Kid) || p.PublicKey.Priv != "" || p.PublicKey.Use != "sig" {
		return nil, errFactoryProof
	}
	pub, err := p.PublicKey.PublicKey()
	if err != nil {
		return nil, errFactoryProof
	}
	now := nowFunc()
	c := new(factoryClaims)
	t, err := jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		if len(t.Header) != 3 || t.Header["typ"] != "JWT" || t.Header["kid"] != p.PublicKey.Kid ||
			t.Method != policy.SigningMethodMLDSA65 {
			return nil, errFactoryProof
		}
		return pub, nil
	}, jwt.WithValidMethods([]string{policy.AlgMLDSA65}), jwt.WithStrictDecoding(),
		jwt.WithIssuer(factoryIssuer), jwt.WithAudience("https://iam.hanzo.ai/factory/hanzoai/"+p.Repository),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || !t.Valid || !p.accepts(c, rev) {
		return nil, errFactoryProof
	}
	if err := claimWorkloadJTI(ctx, db, c.Issuer, c.ID, c.Subject, c.ExpiresAt.Time, now); err != nil {
		return nil, err
	}
	if !nowFunc().Before(c.ExpiresAt.Time) {
		return nil, errFactoryProof
	}
	return &FactoryRelease{
		Repository: c.Repository, Revision: c.SHA, JobID: c.JobID, RunID: c.RunID,
		TaskID: c.TaskID, RunnerID: c.RunnerID, AttemptID: c.AttemptID, Attempt: c.Attempt,
	}, nil
}
