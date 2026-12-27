// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package faultdb

import (
	"context"
	"errors"

	"hanzo.ai/orm"
)

// Rerun is a store on which one transaction fails to serialize and is run again,
// as the sql store runs it, with another writer's work done in between.
type Rerun struct {
	orm.DB

	// Skip is how many transactions pass before the one refused.
	Skip int
	// Read refuses the transaction at its first row lock; otherwise it is refused
	// at its commit, when fn has already succeeded.
	Read bool
	// Between runs after the first attempt is rolled back.
	Between func()

	ran bool
}

// Ran reports whether the refused attempt has happened.
func (r *Rerun) Ran() bool { return r.ran }

// RunInTransaction runs the chosen transaction twice and every other once.
func (r *Rerun) RunInTransaction(ctx context.Context, fn func(orm.DB) error) error {
	if r.ran || r.Skip > 0 {
		r.Skip--
		return r.DB.RunInTransaction(ctx, fn)
	}
	r.ran = true
	err := r.DB.RunInTransaction(ctx, func(tx orm.DB) error {
		if r.Read {
			tx = unlocked{tx}
		}
		if err := fn(tx); err != nil {
			return err
		}
		return orm.ErrSerializationFailure
	})
	if !errors.Is(err, orm.ErrSerializationFailure) {
		return err
	}
	if r.Between != nil {
		r.Between()
	}
	return r.DB.RunInTransaction(ctx, fn)
}

// unlocked is a transaction whose row locks are refused.
type unlocked struct{ orm.DB }

func (unlocked) GetForUpdate(context.Context, orm.Key, any) error {
	return orm.ErrSerializationFailure
}
