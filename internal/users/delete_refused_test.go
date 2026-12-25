// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"context"
	"testing"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/principal"
	"hanzo.ai/iam/pkg/schema"
)

// before runs a step ahead of each transaction of the store it wraps.
type before struct {
	orm.DB
	step func()
}

func (b before) RunInTransaction(ctx context.Context, fn func(tx orm.DB) error) error {
	b.step()
	return b.DB.RunInTransaction(ctx, fn)
}

// A removal the transaction refuses, its account the last administrator by then,
// has shed only rows that grant nothing: the account, its live token and its
// session stay.
func TestDelete_RefusedInTheTransactionKeepsWhatCanStillGrant(t *testing.T) {
	ctx := principal.Bind(context.Background(), &principal.Principal{Org: policy.AdminOrg, User: "boss", Sudo: true})
	rows := consentTestDB(t)
	for _, name := range []string{"root", "boss"} {
		if _, err := New(rows).Create(ctx, &CreateInput{User: schema.User{Owner: policy.AdminOrg, Name: name}, Type: "normal-user", Admin: true}); err != nil {
			t.Fatal(err)
		}
	}
	subject := policy.AdminOrg + "/root"
	for name, ttl := range map[string]int{"spent": 60, "live": 3600} {
		row := orm.New[schema.Token](rows)
		row.Owner, row.Name, row.User = policy.AdminOrg, name, subject
		row.AccessTokenHash, row.ExpiresIn = name, ttl
		row.CreatedTime = time.Now().UTC().Format(time.RFC3339)
		if name == "spent" {
			row.CreatedTime = "2020-01-01T00:00:00Z"
		}
		row.SetId(policy.AdminOrg + "/" + name)
		if err := row.CreateCtx(ctx); err != nil {
			t.Fatal(err)
		}
		if name == "spent" {
			row.CreatedAt = row.CreatedAt.AddDate(-6, 0, 0)
			if err := row.UpdateCtx(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	session := orm.New[schema.Session](rows)
	session.Owner, session.Name, session.Application, session.SessionId = policy.AdminOrg, "root", "app", []string{"s"}
	session.SetId(policy.AdminOrg + "/root/app")
	if err := session.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	tokens := func() (names []string) {
		t.Helper()
		all, err := orm.TypedQuery[schema.Token](rows).Filter("User=", subject).GetAll(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range all {
			names = append(names, row.Name)
		}
		return names
	}

	// The other administrator stands down once the spent row is gone, which is
	// after the checks and before the removal's own transaction.
	stood := false
	db := before{DB: rows, step: func() {
		if stood || len(tokens()) != 1 {
			return
		}
		stood = true
		boss, err := New(rows).lookup(ctx, policy.AdminOrg, "boss")
		if err != nil {
			t.Fatal(err)
		}
		boss.IsAdmin = false
		if err := boss.UpdateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}}
	_, err := New(db).Delete(ctx, &Ref{Owner: policy.AdminOrg, Name: "root"})
	if err == nil {
		t.Fatal("the last administrator was removed")
	}
	if !stood {
		t.Fatalf("refused before the transaction: %v %v", err, tokens())
	}
	if got := tokens(); len(got) != 1 || got[0] != "live" {
		t.Errorf("token rows: %v, want the live one", got)
	}
	if u, err := New(rows).lookup(ctx, policy.AdminOrg, "root"); err != nil || u == nil || !u.IsAdmin || u.Epoch != 0 {
		t.Errorf("account: %+v %v", u, err)
	}
	if n, err := orm.TypedQuery[schema.Session](rows).Filter("Name=", "root").Count(ctx); err != nil || n != 1 {
		t.Errorf("sessions: %d %v", n, err)
	}
}
