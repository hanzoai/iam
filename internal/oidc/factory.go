// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
)

const factoryIssuer = "https://factory.hanzo.ai"
const factoryMain = "refs/heads/main"

var (
	factoryName      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	factoryImageName = regexp.MustCompile(`^[a-z0-9]+(([.]|_{1,2}|-+)[a-z0-9]+)*$`)
	factoryDigest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	errFactoryProof  = errors.New("IAM: invalid Factory release proof")
)

// FactoryReleasePolicy is an operator's binding for one protected-main job.
// Repository is the short name under hanzoai. Pin the dedicated public key
// independently of the assertion. Never populate this policy from a request.
type FactoryReleasePolicy struct {
	// GitClientID opts into server-only DMZ admission. It is pinned by the
	// operator independently of the signed job and native peer token.
	GitClientID                                  string
	PublicKey                                    policy.JWK
	IAMOrg, IAMSubject, ReleasePermission        string
	Repository, ReleaseTarget, RecipeDigest      string
	OwnerID, RepositoryID, BuildRepositoryID     int64
	WorkflowBlob, BuildCommit, BuildWorkflowBlob string
	BothArchitectures                            bool
}

// FactoryReleaseGate identifies a successful test task in the same expansion
// and attempt. IDs are canonical decimal strings on the wire.
type FactoryReleaseGate struct {
	Job        string `json:"job"`
	Label      string `json:"label"`
	JobID      string `json:"job_id"`
	TaskID     string `json:"task_id"`
	RunnerID   string `json:"runner_id"`
	Conclusion string `json:"conclusion"`
}

// FactoryRelease identifies the consumed job for auditing. This receipt is
// not a bearer credential. It conveys no IAM role, KMS or signing privileges.
type FactoryRelease struct {
	GitClientID, Execution                                           string
	IAMOrg, IAMSubject, ReleasePermission                            string
	Repository, RepositoryURL, Revision, ReleaseTarget, RecipeDigest string
	OwnerID, RepositoryID, BuildRepositoryID                         string
	Ref, Event, WorkflowRef, WorkflowBlob                            string
	RefProtected                                                     bool
	BuildWorkflowRef, BuildCommit, BuildWorkflowBlob                 string
	Job, JobID, RunID, TaskID, RunnerID, AttemptID, Attempt          string
	Gates                                                            []FactoryReleaseGate
}

type factoryClaims struct {
	assertionClaims
	GitClientID       json.RawMessage      `json:"iam_client_id"`
	Execution         json.RawMessage      `json:"execution"`
	IAMOrg            string               `json:"iam_org"`
	IAMSubject        string               `json:"iam_subject"`
	ReleasePermission string               `json:"release_permission"`
	ReleaseTarget     string               `json:"release_target"`
	RecipeDigest      string               `json:"recipe_digest"`
	RepositoryURL     string               `json:"repository_url"`
	WorkflowBlob      string               `json:"workflow_blob_sha"`
	BuildRepositoryID string               `json:"job_workflow_repository_id"`
	BuildWorkflowBlob string               `json:"job_workflow_blob_sha"`
	Gates             []FactoryReleaseGate `json:"gate_jobs"`
	Job               string               `json:"job"`
	JobID             string               `json:"job_id"`
	RunID             string               `json:"run_id"`
	Attempt           string               `json:"run_attempt"`
	AttemptID         string               `json:"run_attempt_id"`
	TaskID            string               `json:"task_id"`
	RunnerID          json.RawMessage      `json:"runner_id"`
	publisherID       string
}

func factoryObjectID(s string) bool {
	return len(s) == 40 && isGitSHA(s) && strings.Trim(s, "0") != ""
}

// Validate verifies the fixed owner, target, workflow and verification key
// before a service accepts any release traffic. This does not authorize a job.
func (p FactoryReleasePolicy) Validate() error {
	if !p.valid() {
		return errFactoryProof
	}
	if _, err := p.PublicKey.PublicKey(); err != nil {
		return errFactoryProof
	}
	return nil
}

func (p FactoryReleasePolicy) valid() bool {
	subject, err := uuid.Parse(p.IAMSubject)
	identity := err == nil && subject != uuid.Nil && subject.String() == p.IAMSubject
	if p.GitClientID != "" {
		identity = p.Repository == "dmz" && p.IAMSubject == "hanzo/hanzo-git" && factoryServiceID.MatchString(p.GitClientID)
	}
	return identity &&
		p.IAMOrg == "hanzo" && p.ReleasePermission == "factory:publish" &&
		p.OwnerID > 0 && p.RepositoryID > 0 && p.BuildRepositoryID > 0 && p.BuildRepositoryID != p.RepositoryID &&
		len(p.Repository) <= 100 && factoryImageName.MatchString(p.Repository) && p.Repository != "ci" &&
		p.ReleaseTarget == "oci.hanzo.ai/hanzoai/"+p.Repository &&
		factoryDigest.MatchString(p.RecipeDigest) && p.RecipeDigest != "sha256:"+strings.Repeat("0", 64) &&
		factoryObjectID(p.BuildCommit) && factoryObjectID(p.WorkflowBlob) && factoryObjectID(p.BuildWorkflowBlob) &&
		factoryName.MatchString(p.PublicKey.Kid) && p.PublicKey.Priv == "" && p.PublicKey.Use == "sig"
}

func factoryID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0 && id == strconv.FormatInt(n, 10)
}

// Git emits only the selected gate(s), sorted by label. Never accept an
// advisory, skipped or repeated gate, or a task executed by the publisher.
func (p FactoryReleasePolicy) acceptsGates(c *factoryClaims) bool {
	if p.BothArchitectures {
		if len(c.Gates) != 2 || c.Gates[0].Job != "test" || c.Gates[1].Job != "test" || c.Gates[1].Label != "linux-arm64" {
			return false
		}
		a, b := c.Gates[0], c.Gates[1]
		if a.JobID == b.JobID || a.TaskID == b.TaskID || a.RunnerID == b.RunnerID {
			return false
		}
	} else if len(c.Gates) != 1 || c.Gates[0].Job != "test-amd64" {
		return false
	}
	for _, g := range c.Gates {
		if !factoryID(g.JobID) || !factoryID(g.TaskID) || !factoryID(g.RunnerID) ||
			g.JobID == c.JobID || g.TaskID == c.TaskID || g.RunnerID == c.publisherID || g.Conclusion != "success" {
			return false
		}
	}
	return c.Gates[0].Label == "linux-amd64"
}

var factoryServiceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,511}$`)

func (p FactoryReleasePolicy) accepts(c *factoryClaims, rev string) bool {
	// Absence is significant. Explicit null, empty strings and mixed modes
	// cannot turn a runner proof into a Git service proof or vice versa.
	if p.GitClientID != "" {
		if c.RunnerID != nil || string(c.Execution) != `"git-server-v2"` || string(c.GitClientID) != `"`+p.GitClientID+`"` {
			return false
		}
	} else if c.Execution != nil || c.GitClientID != nil || json.Unmarshal(c.RunnerID, &c.publisherID) != nil || !factoryID(c.publisherID) {
		return false
	}
	for _, id := range []string{c.JobID, c.RunID, c.Attempt, c.AttemptID, c.TaskID} {
		if !factoryID(id) {
			return false
		}
	}
	repo := "hanzoai/" + p.Repository
	sub := fmt.Sprintf("repo:hanzoai@%d/%s@%d:ref:%s:run:%s:attempt:%s:job:%s:task:%s",
		p.OwnerID, p.Repository, p.RepositoryID, factoryMain, c.RunID, c.Attempt, c.JobID, c.TaskID)
	jti := fmt.Sprintf("factory:%d:%s:%s:%s:%s", p.RepositoryID, c.RunID, c.AttemptID, c.JobID, c.TaskID)
	return c.Subject == sub && c.ID == jti && len(c.Audience) == 1 &&
		c.IAMOrg == p.IAMOrg && c.IAMSubject == p.IAMSubject && c.ReleasePermission == p.ReleasePermission &&
		c.ReleaseTarget == p.ReleaseTarget && c.RecipeDigest == p.RecipeDigest &&
		c.RepositoryOwner == "hanzoai" && c.RepositoryOwnerID == strconv.FormatInt(p.OwnerID, 10) &&
		c.Repository == repo && c.RepositoryID == strconv.FormatInt(p.RepositoryID, 10) &&
		c.RepositoryURL == "https://factory.hanzo.ai/"+repo && c.BuildRepositoryID == strconv.FormatInt(p.BuildRepositoryID, 10) &&
		c.WorkflowBlob == p.WorkflowBlob && c.BuildWorkflowBlob == p.BuildWorkflowBlob && p.acceptsGates(c) &&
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
	if db == nil {
		return nil, errFactoryProof
	}
	return consumeFactoryRelease(ctx, p, rev, raw, func(c *factoryClaims, now time.Time) error {
		return claimWorkloadJTI(ctx, db, c.Issuer, c.ID, c.Subject, c.ExpiresAt.Time, now)
	})
}

func consumeFactoryRelease(ctx context.Context, p FactoryReleasePolicy, rev, raw string, claim func(*factoryClaims, time.Time) error) (*FactoryRelease, error) {
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > 12<<10 ||
		!p.valid() || !factoryObjectID(rev) {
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
	if err := claim(c, now); err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !nowFunc().Before(c.ExpiresAt.Time) {
		return nil, errFactoryProof
	}
	execution := ""
	if p.GitClientID != "" {
		execution = "git-server-v2"
	}
	return &FactoryRelease{
		Execution: execution, GitClientID: p.GitClientID,
		IAMOrg: c.IAMOrg, IAMSubject: c.IAMSubject, ReleasePermission: c.ReleasePermission,
		ReleaseTarget: c.ReleaseTarget, RecipeDigest: c.RecipeDigest,
		OwnerID: c.RepositoryOwnerID, RepositoryID: c.RepositoryID, BuildRepositoryID: c.BuildRepositoryID,
		Repository: c.Repository, RepositoryURL: c.RepositoryURL, Revision: c.SHA,
		Ref: c.Ref, RefProtected: c.RefProtected == "true", Event: c.EventName, WorkflowRef: c.WorkflowRef, WorkflowBlob: c.WorkflowBlob,
		BuildWorkflowRef: c.JobWorkflowRef, BuildCommit: c.JobWorkflowSHA, BuildWorkflowBlob: c.BuildWorkflowBlob,
		Job: c.Job, JobID: c.JobID, RunID: c.RunID, Gates: c.Gates,
		TaskID: c.TaskID, RunnerID: c.publisherID, AttemptID: c.AttemptID, Attempt: c.Attempt,
	}, nil
}
