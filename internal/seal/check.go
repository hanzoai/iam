// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package seal

import (
	"context"
	"errors"
	"fmt"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// The one row of kind seals, and the plain value, user and purpose it is sealed
// with. Ids are unique across kinds, so the id names its kind.
const (
	checkKind    = "seals"
	checkID      = "seals/check"
	checkValue   = "check"
	checkUser    = "seals/check"
	checkPurpose = "check"
)

// Check reports whether the mounted key is the one db is sealed under: it opens
// the check value db holds. A db with none is given one, sealed under the
// current key. The insert is conditional, so of processes racing to write it one
// wins and every process opens the winner's.
func Check(ctx context.Context, db orm.DB) error {
	row := orm.New[schema.Seal](db)
	key := db.NewKey(checkKind, checkID, 0, nil)
	err := db.Get(ctx, key, row)
	if orm.IsNotFound(err) {
		if row.Value, err = Seal(checkValue, checkUser, checkPurpose); err != nil {
			return err
		}
		row.CreatedAt = time.Now()
		row.UpdatedAt = row.CreatedAt
		if _, err = db.CreateIfAbsent(ctx, key, row); err != nil {
			return fmt.Errorf("seal: write the check value: %w", err)
		}
		row = orm.New[schema.Seal](db)
		err = db.Get(ctx, key, row)
	}
	if err != nil {
		return fmt.Errorf("seal: read the check value: %w", err)
	}
	if !Sealed(row.Value) {
		return errors.New("seal: the check value is not sealed")
	}
	plain, err := Open(row.Value, checkUser, checkPurpose)
	if err != nil {
		return fmt.Errorf("seal: this key does not open the database's check value: %w", err)
	}
	if plain != checkValue {
		return errors.New("seal: the check value is not the expected one")
	}
	return nil
}

// Rotate seals the check value under the current key, once [Check] has opened
// it, so the key that sealed it can be dropped.
func Rotate(ctx context.Context, db orm.DB) error {
	if err := Check(ctx, db); err != nil {
		return err
	}
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		row, err := orm.GetForUpdate[schema.Seal](tx, checkID)
		if err != nil {
			return err
		}
		if Current(row.Value) {
			return nil
		}
		if row.Value, err = Seal(checkValue, checkUser, checkPurpose); err != nil {
			return err
		}
		return row.UpdateCtx(ctx)
	})
}
