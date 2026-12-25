// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/pkg/schema"
)

// The rows of an account that can grant nothing go before the transaction that
// removes it, so a removal that fails there has shed them and kept the rest.
func TestDelete_ShedsSpentRowsBeforeTheTransaction(t *testing.T) {
	ctx := context.Background()
	rows := consentTestDB(t)
	db := &faultdb.DB{DB: rows}
	if _, err := New(db).Create(ctx, &CreateInput{User: schema.User{Owner: "hanzo", Name: "mint"}, Type: "normal-user"}); err != nil {
		t.Fatal(err)
	}
	add := func(name, hash string, ttl int) {
		t.Helper()
		row := orm.New[schema.Token](rows)
		row.Owner, row.Name, row.User = "hanzo", name, "hanzo/mint"
		row.AccessTokenHash, row.ExpiresIn = hash, ttl
		row.CreatedTime = "2020-01-01T00:00:00Z"
		if ttl > 3600 {
			row.ExpiresIn = 1 << 30
		}
		row.SetId("hanzo/" + name)
		if err := row.CreateCtx(ctx); err != nil {
			t.Fatal(err)
		}
		// The row's age is its CreatedTime here.
		row.CreatedAt = row.CreatedAt.AddDate(-6, 0, 0)
		if err := row.UpdateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const spent = 1100
	for i := range spent {
		add(fmt.Sprintf("cc-%04d", i), fmt.Sprintf("h%d", i), 60)
	}
	add("live", "live-hash", 1<<20)
	held := func() int {
		t.Helper()
		n, err := orm.TypedQuery[schema.Token](rows).Filter("User=", "hanzo/mint").Count(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	db.FailWrite("audit_logs", errors.New("disk full"))
	if _, err := New(db).Delete(ctx, &Ref{Owner: "hanzo", Name: "mint"}); err == nil {
		t.Fatal("removed with no audit row")
	}
	if n := held(); n != 1 {
		t.Errorf("after a removal that failed: %d rows, want the live one", n)
	}
	db.FailWrite("audit_logs", nil)
	if out, err := New(db).Delete(ctx, &Ref{Owner: "hanzo", Name: "mint"}); err != nil || !out.Deleted {
		t.Fatalf("removal: %+v %v", out, err)
	}
	if n := held(); n != 0 {
		t.Errorf("%d rows name a removed account", n)
	}
}
