// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package otp

import (
	"context"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/internal/faultdb"
)

// Of two submissions of one code, the one whose commit is refused runs again,
// finds the code spent and is refused.
func TestACodeSpentInBetweenIsRefused(t *testing.T) {
	rows, r, now := openDB(t), &recorder{}, time.Now()
	bind(t, r)
	ctx := context.Background()
	ada := account(t, rows, "hanzo", "ada", "ada@example.com", "")
	if err := Issue(ctx, rows, "hanzo", "ada@example.com", "", ada, now); err != nil {
		t.Fatal(err)
	}
	code := r.sent[0][strings.LastIndex(r.sent[0], ":")+1:]
	db := &faultdb.Rerun{DB: rows, Between: func() {
		if ok, err := Consume(ctx, rows, ada, "ada@example.com", code, now); err != nil || !ok {
			t.Fatalf("the other submission: ok=%v err=%v", ok, err)
		}
	}}
	if ok, err := Consume(ctx, db, ada, "ada@example.com", code, now); err != nil || ok || !db.Ran() {
		t.Fatalf("ok=%v err=%v ran=%v: one code was accepted twice", ok, err, db.Ran())
	}
}

// A submission nobody raced is accepted by its second run.
func TestACodeIsAcceptedByTheRunThatCommits(t *testing.T) {
	rows, r, now := openDB(t), &recorder{}, time.Now()
	bind(t, r)
	ctx := context.Background()
	ada := account(t, rows, "hanzo", "ada", "ada@example.com", "")
	if err := Issue(ctx, rows, "hanzo", "ada@example.com", "", ada, now); err != nil {
		t.Fatal(err)
	}
	code := r.sent[0][strings.LastIndex(r.sent[0], ":")+1:]
	db := &faultdb.Rerun{DB: rows}
	if ok, err := Consume(ctx, db, ada, "ada@example.com", code, now); err != nil || !ok || !db.Ran() {
		t.Fatalf("ok=%v err=%v ran=%v", ok, err, db.Ran())
	}
}
