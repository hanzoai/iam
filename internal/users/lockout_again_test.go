// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"context"
	"testing"
	"time"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A sign-in whose row lock is refused because another writer held the row runs
// again, and is answered by the run that read the row: the right password signs
// in, a wrong one counts once, and a lock set in between holds.
func TestAuthenticate_RunsAgainAfterACollision(t *testing.T) {
	const pw = "s3cret-pw correct"
	ctx, now := context.Background(), time.Now()
	for _, tc := range []struct {
		name, password string
		read, lock     bool
		ok, locked     bool
		wrong          int
	}{
		{name: "right, lock refused", password: pw, read: true, ok: true},
		{name: "right, commit refused", password: pw, ok: true},
		{name: "wrong, lock refused", password: "WRONG", read: true, wrong: 1},
		{name: "wrong, commit refused", password: "WRONG", wrong: 1},
		{name: "right, locked in between", password: pw, read: true, lock: true, locked: true, wrong: LockThreshold},
		{name: "right, locked before the commit", password: pw, lock: true, locked: true, wrong: LockThreshold},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := consentTestDB(t)
			if _, err := New(rows).Create(ctx, &CreateInput{User: schema.User{Owner: "hanzo", Name: "ada"}, Password: pw}); err != nil {
				t.Fatal(err)
			}
			read := func() *schema.User {
				t.Helper()
				u, err := store.GetUserByName(ctx, rows, "hanzo", "ada")
				if err != nil || u == nil {
					t.Fatalf("read the account: %v %v", u, err)
				}
				return u
			}
			db := &faultdb.Rerun{DB: rows, Read: tc.read, Between: func() {
				if !tc.lock {
					return
				}
				for range LockThreshold {
					if _, _, err := Authenticate(ctx, rows, read(), "WRONG", "", now); err != nil {
						t.Fatal(err)
					}
				}
			}}
			ok, locked, err := Authenticate(ctx, db, read(), tc.password, "", now)
			if err != nil || ok != tc.ok || locked != tc.locked || !db.Ran() {
				t.Fatalf("ok=%v locked=%v err=%v ran=%v, want ok=%v locked=%v", ok, locked, err, db.Ran(), tc.ok, tc.locked)
			}
			if n := read().SigninWrongTimes; n != tc.wrong {
				t.Errorf("%d wrong attempts counted, want %d", n, tc.wrong)
			}
		})
	}
}
