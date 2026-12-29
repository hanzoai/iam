// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server

import (
	"context"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/oidc"
)

// FactoryReleasePolicy binds one Factory repository to the publisher job.
type FactoryReleasePolicy = oidc.FactoryReleasePolicy

// FactoryRelease is an audit record for a consumed release proof.
type FactoryRelease = oidc.FactoryRelease

// ConsumeFactoryRelease checks a single protected-main job against operator
// policy and a server-resolved main commit. It never issues an access token.
// Use the shared IAM database, with the build recipe checked independently.
func ConsumeFactoryRelease(ctx context.Context, db orm.DB, p FactoryReleasePolicy, mainSHA, proof string) (*FactoryRelease, error) {
	return oidc.ConsumeFactoryRelease(ctx, db, p, mainSHA, proof)
}
