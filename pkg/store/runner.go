// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"errors"
	"sort"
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

// ListRunnerCredentials lists the credentials the person named by the "<owner>/<name>"
// key issued, and those acting for each org in orgs, newest first. Every one is
// returned: what is shown first, and what is paged, is the caller's to say.
func ListRunnerCredentials(ctx context.Context, db orm.DB, user string, orgs []string) ([]*schema.RunnerCredential, error) {
	seen := map[string]bool{}
	var out []*schema.RunnerCredential
	add := func(rows []*schema.RunnerCredential, err error) error {
		if err != nil && !errors.Is(err, orm.ErrNotFound) {
			return err
		}
		for _, r := range rows {
			if r != nil && !seen[r.Name] {
				seen[r.Name] = true
				out = append(out, r)
			}
		}
		return nil
	}
	if err := add(orm.TypedQuery[schema.RunnerCredential](db).Filter("User=", user).GetAll(ctx)); err != nil {
		return nil, err
	}
	for _, org := range orgs {
		if err := add(orm.TypedQuery[schema.RunnerCredential](db).Filter("Org=", org).Filter("Kind=", "org").GetAll(ctx)); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedTime != out[j].CreatedTime {
			return out[i].CreatedTime > out[j].CreatedTime
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}
