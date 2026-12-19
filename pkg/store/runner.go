// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// GetRunnerCredential resolves a runner credential by its id, which is unguessable
// and names exactly one row; (nil, nil) when none does.
func GetRunnerCredential(_ context.Context, db orm.DB, id string) (*schema.RunnerCredential, error) {
	if id == "" {
		return nil, nil
	}
	row, err := orm.TypedQuery[schema.RunnerCredential](db).Filter("Name=", id).First()
	if errors.Is(err, orm.ErrNotFound) {
		return nil, nil
	}
	return row, err
}

// LiveRunnerCredentials counts the credentials the person named by the
// "<owner>/<name>" key issued that are neither revoked nor expired at now.
func LiveRunnerCredentials(ctx context.Context, db orm.DB, user string, now time.Time) (int, error) {
	n, err := orm.TypedQuery[schema.RunnerCredential](db).
		Filter("User=", user).
		Filter("Revoked=", false).
		Filter("Expires>", now.UTC().Format(time.RFC3339)).
		Count(ctx)
	if errors.Is(err, orm.ErrNotFound) {
		return 0, nil
	}
	return n, err
}
