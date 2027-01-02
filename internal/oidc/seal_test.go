// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/seal"
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/pkg/schema"
)

// An authenticator secret under a dropped key does not stop the way back in.
func TestRecoveryCodeAnswersBesideAnUnopenableSecret(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})
	enrolled(t, db, "alice", "pw")
	const lost = "$seal$gone$AAAA"
	giveRecovery(t, db, "recover-me")
	u := userRow(t, db, "alice")
	u.TotpSecret = lost
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	resp, _ := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "alice", "password": "pw", "type": "code", "clientId": "hanzo-app",
	}))
	_, body := do(t, app, jsonReq("POST", PathLogin, map[string]any{
		"type": "code", "clientId": "hanzo-app", "challenge": challengeOf(t, resp), "recoveryCode": "recover-me",
	}))
	if m := decode(t, body); m["status"] != "ok" {
		t.Fatalf("the recovery code was refused: %v", m["msg"])
	}
	if got := userRow(t, db, "alice"); len(got.RecoveryCodes) != 0 || got.TotpSecret != lost {
		t.Fatalf("codes %d, secret changed %v", len(got.RecoveryCodes), got.TotpSecret != lost)
	}
}

// A service account given its UUID keeps a password sealed before it had one.
func TestRunnerSubjectRebindsSealedValues(t *testing.T) {
	db := openTestDB(t)
	sa := orm.New[schema.User](db)
	sa.Owner, sa.Name = "acme", "acme-runner"
	var err error
	if sa.PasswordHash, err = seal.Seal("digest", sa.Anchor(), seal.Password); err != nil {
		t.Fatal(err)
	}
	sa.SetId("acme/acme-runner")
	if err := sa.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	got, err := runnerSubject(context.Background(), db, sa)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(got.Id); err != nil {
		t.Fatalf("no UUID: %q", got.Id)
	}
	if plain, err := seal.Open(got.PasswordHash, got.Anchor(), seal.Password); err != nil || plain != "digest" {
		t.Fatalf("the sealed password does not open: %v", err)
	}
}
