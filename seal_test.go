// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/bcrypt"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/seal"
	"hanzo.ai/iam/internal/users"
)

func sealLine(id string) string {
	raw := make([]byte, 32)
	rand.Read(raw)
	return id + " " + base64.StdEncoding.EncodeToString(raw)
}

func runSeal(t *testing.T, db orm.DB, apply bool) string {
	t.Helper()
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := sealCredentials(context.Background(), cmd, db, apply); err != nil {
		t.Fatalf("sealCredentials(apply=%v): %v\n%s", apply, err, out.String())
	}
	return out.String()
}

// The report writes nothing; --apply seals every row keeping its password type,
// a second run finds nothing, and a new first key takes over from the old.
func TestSealCommand(t *testing.T) {
	t.Cleanup(func() { keyring.Forget(keyring.Seal) })
	first := sealLine("one")
	keyring.Set(keyring.Seal, first)

	db := backfillDB(t)
	seedUser(t, db, "hanzo", "ada", "", "")
	u := storedUser(t, db, "hanzo", "ada")
	digest, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u.PasswordHash, u.PasswordType, u.TotpSecret = string(digest), "bcrypt", "JBSWY3DPEHPK3PXP"
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	if out := runSeal(t, db, false); !strings.Contains(out, "would convert 1 of 1") || !strings.Contains(out, "not sealed: 2 values") {
		t.Fatalf("report: %s", out)
	}
	if storedUser(t, db, "hanzo", "ada").PasswordHash != string(digest) {
		t.Fatal("the report wrote")
	}

	if out := runSeal(t, db, true); !strings.Contains(out, "converted 1 of 1") || !strings.Contains(out, "key one: 2 values") {
		t.Fatalf("apply: %s", out)
	}
	row := storedUser(t, db, "hanzo", "ada")
	if row.PasswordType != "bcrypt" || !seal.Current(row.PasswordHash) {
		t.Fatalf("type %q", row.PasswordType)
	}
	if ok, err := users.VerifyPassword(row, "pw", ""); err != nil || !ok {
		t.Fatalf("the sealed bcrypt digest refuses the password: %v", err)
	}
	if out := runSeal(t, db, true); !strings.Contains(out, "converted 0 of 1") {
		t.Fatalf("second run: %s", out)
	}

	second := sealLine("two")
	keyring.Set(keyring.Seal, second+"\n"+first)
	if out := runSeal(t, db, true); !strings.Contains(out, "key two: 2 values") || strings.Contains(out, "key one") {
		t.Fatalf("rotate: %s", out)
	}
	// The old key can now be dropped, the check value included.
	keyring.Set(keyring.Seal, second)
	if err := seal.Check(context.Background(), db); err != nil {
		t.Fatal(err)
	}
}
