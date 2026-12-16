// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const charter = "/v1/iam/charter"

// platformRig is the rig with its console a platform application: the operator
// signs in at one of the platform's own, which is the only token charter takes.
func platformRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	app, err := store.GetApplicationByName(context.Background(), r.db, "admin", "console")
	if err != nil || app == nil {
		t.Fatalf("console: %v", err)
	}
	app.Platform = true
	if err := app.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func answer(t *testing.T, body string) (string, map[string]any) {
	t.Helper()
	var env struct {
		Status string         `json:"status"`
		Msg    string         `json:"msg"`
		Data   map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return env.Status + " " + env.Msg, env.Data
}

// Only a platform operator founds an org for somebody else's account. An org admin
// of the very org the account sits in is not one, however much they administer.
func TestCharter_OnlyASuperAdmin(t *testing.T) {
	r := platformRig(t)
	seedUser(t, r.db, "hanzo", "stray", false)
	for _, sub := range []string{"hanzo/boss", "hanzo/nobody"} {
		code, body := r.post(t, charter, sub, `{"owner":"hanzo","name":"stray"}`)
		if code != 403 {
			t.Fatalf("%s: charter = %d %s, want 403", sub, code, body)
		}
	}
	if u, _ := store.GetUserByName(context.Background(), r.db, "hanzo", "stray"); u == nil {
		t.Fatal("a refused request moved the account")
	}
}

// A dry run says what would be done and writes nothing; the run does it, keeps the
// account's identity, and leaves the row that is the way back.
func TestCharter_DryRunThenRun(t *testing.T) {
	r := platformRig(t)
	ctx := context.Background()
	seedUser(t, r.db, "hanzo", "stray", false)
	before, _ := store.GetUserByName(ctx, r.db, "hanzo", "stray")

	code, body := r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"stray","dryRun":true}`)
	if code != 200 {
		t.Fatalf("dry run = %d %s", code, body)
	}
	if status, data := answer(t, body); status != "ok " || data["org"] != "stray" || data["from"] != "hanzo/stray" || data["dryRun"] != true {
		t.Fatalf("dry run answered %s %v", status, data)
	}
	if org, _ := store.GetOrganizationByName(ctx, r.db, "stray"); org != nil {
		t.Fatal("a dry run founded the org")
	}
	if u, _ := store.GetUserByName(ctx, r.db, "hanzo", "stray"); u == nil {
		t.Fatal("a dry run moved the account")
	}

	code, body = r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"stray"}`)
	if code != 200 {
		t.Fatalf("run = %d %s", code, body)
	}
	if status, data := answer(t, body); status != "ok " || data["org"] != "stray" || data["dryRun"] != false {
		t.Fatalf("run answered %s %v", status, data)
	}
	after, _ := store.GetUserByName(ctx, r.db, "stray", "stray")
	if after == nil {
		t.Fatal("the account is not in its org")
	}
	if after.Model.Id() != before.Model.Id() {
		t.Fatalf("the account's id changed: %q -> %q", before.Model.Id(), after.Model.Id())
	}
	if u, _ := store.GetUserByName(ctx, r.db, "hanzo", "stray"); u != nil {
		t.Fatal("the account is still in hanzo")
	}
	// Recorded: who asked, for whom, what became of it.
	logs, err := orm.TypedQuery[schema.AuditLog](r.db).Filter("RequestUri=", charter).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		t.Fatalf("audit: %v", err)
	}
	var ran bool
	for _, l := range logs {
		ran = ran || (l.User == "admin/z" && l.Object == "hanzo/stray" && l.StatusCode == 200 && l.Organization == "stray")
	}
	if !ran {
		t.Fatalf("the operator's act is not on the trail: %+v", logs)
	}
	// Asking again finds the account where it was left: nothing to found twice.
	if code, _ := r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"stray"}`); code != 404 {
		t.Fatalf("charter of an account already moved = %d, want 404", code)
	}
}

// Platform identities are provisioned, never founded an org: an account of the
// admin org, an administrator, and a name that is nobody.
func TestCharter_RefusesWhoIsNotACustomer(t *testing.T) {
	r := platformRig(t)
	for body, want := range map[string]int{
		`{"owner":"admin","name":"z"}`:        400, // the operator's own org
		`{"owner":"hanzo","name":"boss"}`:     409, // administers its org already
		`{"owner":"hanzo","name":"ghost"}`:    404,
		`{"owner":"","name":"ghost"}`:         400,
		`{"owner":"built-in","name":"alice"}`: 400,
	} {
		if code, resp := r.post(t, charter, "admin/z", body); code != want {
			t.Errorf("charter %s = %d %s, want %d", body, code, resp, want)
		}
	}
	if u, _ := store.GetUserByName(context.Background(), r.db, "admin", "z"); u == nil || u.Owner != "admin" {
		t.Fatal("the operator's account moved")
	}
}

// A SuperAdmin's token minted for a tenant's application founds nothing: the
// application holds it, and a tenant's application must not be able to do with it
// what only the platform does.
func TestCharter_RefusesATokenFromATenantsApplication(t *testing.T) {
	r := newRig(t) // console is NOT a platform application here
	seedUser(t, r.db, "hanzo", "stray", false)
	if code, body := r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"stray"}`); code != 401 {
		t.Fatalf("charter on a non-platform application's token = %d %s, want 401", code, body)
	}
	if u, _ := store.GetUserByName(context.Background(), r.db, "hanzo", "stray"); u == nil {
		t.Fatal("the account moved")
	}
}

// Every answer a SuperAdmin gets is on the trail, refusals and dry runs included.
func TestCharter_EveryAnswerIsRecorded(t *testing.T) {
	r := platformRig(t)
	seedUser(t, r.db, "hanzo", "stray", false)
	r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"ghost"}`)
	r.post(t, charter, "admin/z", `{"owner":"hanzo","name":"stray","dryRun":true}`)
	logs, _ := orm.TypedQuery[schema.AuditLog](r.db).Filter("RequestUri=", charter).GetAll(context.Background())
	seen := map[string]int{}
	for _, l := range logs {
		if l.User == "admin/z" {
			seen[l.Object] = l.StatusCode
		}
	}
	if seen["hanzo/ghost"] != 404 || seen["hanzo/stray (dry run)"] != 200 {
		t.Fatalf("trail = %v, want the refusal and the dry run", seen)
	}
}
