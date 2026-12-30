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

// FactoryReleaseGate names a passed test task bound to a release.
type FactoryReleaseGate = oidc.FactoryReleaseGate

// ConsumeFactoryRelease checks a single protected-main job against operator
// policy and a server-resolved main commit. It never issues an access token.
// Use the shared IAM database, with the build recipe checked independently.
func ConsumeFactoryRelease(ctx context.Context, db orm.DB, p FactoryReleasePolicy, mainSHA, proof string) (*FactoryRelease, error) {
	return oidc.ConsumeFactoryRelease(ctx, db, p, mainSHA, proof)
}

// FactoryReleaseStore atomically spends a single proof across all replicas.
type FactoryReleaseStore = oidc.FactoryReleaseStore

// FactoryReleaseSQLStore uses the application's existing native SQL pool.
type FactoryReleaseSQLStore = oidc.FactoryReleaseSQLStore

// FactoryReleaseReplayDDL is applied out-of-band before enabling this feature.
const FactoryReleaseReplayDDL = oidc.FactoryReleaseReplayDDL

// ConsumeFactoryReleaseOnce is the native service admission path. Bind all
// replicas to the same durable store. Never retry a failed admission through
// the ORM path or another database.
func ConsumeFactoryReleaseOnce(ctx context.Context, store FactoryReleaseStore, p FactoryReleasePolicy, mainSHA, proof string) (*FactoryRelease, error) {
	return oidc.ConsumeFactoryReleaseOnce(ctx, store, p, mainSHA, proof)
}
