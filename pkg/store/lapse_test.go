// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// base is the expiry the boundary cases are measured from.
var base = time.Unix(1_800_000_000, 0)

func putToken(t *testing.T, db orm.DB, tok schema.Token) {
	t.Helper()
	tok.Owner = "admin"
	if err := PersistToken(context.Background(), db, &tok); err != nil {
		t.Fatal(err)
	}
}

// refresh is a token row whose one credential is a refresh token ending at end.
func refresh(name, family string, end int64) schema.Token {
	return schema.Token{Name: name, RefreshFamily: family, RefreshTokenHash: "hash-" + name, RefreshExpireIn: end}
}

func tokenThere(t *testing.T, db orm.DB, name string) bool {
	t.Helper()
	_, err := orm.Get[schema.Token](db, "admin/"+name)
	if err != nil && !orm.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// pruneAll is one removing pass at now.
func pruneAll(t *testing.T, db orm.DB, now time.Time) {
	t.Helper()
	if _, err := Prune(context.Background(), db, nil, t.TempDir(), now); err != nil {
		t.Fatal(err)
	}
}

func TestPruneBoundary(t *testing.T) {
	end := base.Unix()
	for _, c := range []struct {
		name string
		at   time.Time
		kept bool
	}{
		{"one second before expiry", base.Add(-time.Second), true},
		{"at expiry", base, true},
		{"one second after expiry", base.Add(time.Second), true},
		{"a replica an hour fast", base.Add(time.Hour), true},
		{"one second inside grace", base.Add(Grace - time.Second), true},
		{"at grace", base.Add(Grace), true},
		{"one second past grace", base.Add(Grace + time.Second), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := memDB(t)
			putToken(t, db, refresh("r", "", end))
			pruneAll(t, db, c.at)
			if got := tokenThere(t, db, "r"); got != c.kept {
				t.Fatalf("there = %v, want %v", got, c.kept)
			}
		})
	}
}

// A row that does not say when a credential it holds ends is kept, and so are a
// device authorization and a refused one.
func TestPruneKeepsWhatDoesNotSay(t *testing.T) {
	db := memDB(t)
	old := base.Unix()
	rows := []schema.Token{
		{Name: "no-refresh-end", RefreshTokenHash: "h1", Code: "c", CodeExpireIn: old, CodeIsUsed: true},
		{Name: "no-access-life", AccessTokenHash: "h2", Code: "d", CodeExpireIn: old, CodeIsUsed: true},
		{Name: "no-code-end", Code: "e"},
		{Name: "nothing"},
		{Name: "device", UserCode: "ABCD", CodeExpireIn: old, Denied: true},
	}
	for _, r := range rows {
		putToken(t, db, r)
	}
	pruneAll(t, db, base.Add(1000*Grace))
	for _, r := range rows {
		if !tokenThere(t, db, r.Name) {
			t.Errorf("%s was removed", r.Name)
		}
	}
}

// An access token is kept for its whole life, counted from the latest moment its
// code could have been redeemed.
func TestPruneAccessToken(t *testing.T) {
	db := memDB(t)
	putToken(t, db, schema.Token{Name: "a", AccessTokenHash: "h", ExpiresIn: 3600})
	row, err := orm.Get[schema.Token](db, "admin/a")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Unix(row.End(), 0)
	if row.End() == 0 || row.Lapse != schema.Stamp(row.End()) {
		t.Fatalf("end %d, lapse %q", row.End(), row.Lapse)
	}
	pruneAll(t, db, end.Add(Grace))
	if !tokenThere(t, db, "a") {
		t.Fatal("removed inside grace")
	}
	pruneAll(t, db, end.Add(Grace+time.Second))
	if tokenThere(t, db, "a") {
		t.Fatal("kept past grace")
	}
}

// Rotated refresh tokens stay while their family has a live one, so presenting
// one again still revokes it.
func TestPruneKeepsAFamilyWithALiveMember(t *testing.T) {
	db := memDB(t)
	ctx := context.Background()
	old, live := base.Unix(), base.Add(30*Grace).Unix()
	for _, n := range []string{"r1", "r2"} {
		r := refresh(n, "f", old)
		r.RefreshConsumed = true
		putToken(t, db, r)
	}
	putToken(t, db, refresh("r3", "f", live))

	pruneAll(t, db, base.Add(10*Grace))
	for _, n := range []string{"r1", "r2", "r3"} {
		if !tokenThere(t, db, n) {
			t.Fatalf("%s removed from a live family", n)
		}
	}
	spent, err := GetTokenByRefreshHash(ctx, db, "hash-r1")
	if err != nil || spent == nil || !spent.RefreshConsumed {
		t.Fatalf("a replay of r1 would not be seen: %+v, %v", spent, err)
	}

	pruneAll(t, db, time.Unix(live, 0).Add(Grace+time.Second))
	for _, n := range []string{"r1", "r2", "r3"} {
		if tokenThere(t, db, n) {
			t.Errorf("%s kept after its family died", n)
		}
	}
}

// A Lapse does not decide: a live member whose Lapse says otherwise still keeps
// its family.
func TestFamilyIsReadNotItsLapse(t *testing.T) {
	now := base.Add(10 * Grace)
	old := refresh("r1", "f", base.Unix())
	live := refresh("r2", "f", now.Add(time.Hour).Unix())
	live.Lapse = schema.Stamp(base.Unix())
	members := func(context.Context, string) ([]json.RawMessage, error) {
		return []json.RawMessage{encoded(t, &old), encoded(t, &live)}, nil
	}
	gone, until, err := judge(context.Background(), "tokens", encoded(t, &old), now, members)
	if err != nil || gone || until != schema.Stamp(now.Add(time.Hour).Unix()) {
		t.Fatalf("gone=%v until=%q err=%v", gone, until, err)
	}
}

func encoded(t *testing.T, v any) json.RawMessage {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// What a removal leaves of a row holds none of its credentials.
func TestPruneEmptiesTheRow(t *testing.T) {
	db, path := fileDB(t)
	r := refresh("r", "", base.Unix())
	r.RefreshToken, r.AccessToken, r.User = "secret-refresh", "secret-access", "acme/alice"
	r.ExpiresIn, r.CreatedTime = 60, base.UTC().Format(time.RFC3339)
	r.CodeExpireIn = base.Unix()
	putToken(t, db, r)
	row, err := orm.Get[schema.Token](db, "admin/r")
	if err != nil {
		t.Fatal(err)
	}
	pruneAll(t, db, time.Unix(row.End(), 0).Add(Grace+time.Second))

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var data string
	var deleted bool
	if err := raw.QueryRow(`SELECT data, deleted FROM _entities WHERE kind = 'tokens'`).Scan(&data, &deleted); err != nil {
		t.Fatal(err)
	}
	if !deleted || strings.Contains(data, "secret") || strings.Contains(data, "alice") || strings.Contains(data, "hash-r") {
		t.Fatalf("deleted=%v data=%s", deleted, data)
	}
}

func TestPruneOtherKinds(t *testing.T) {
	db := memDB(t)
	ctx := context.Background()
	ch := func(name string, expire int64) {
		c := orm.New[schema.LoginChallenge](db)
		c.Owner, c.Name, c.ExpireIn = "admin", name, expire
		c.SetId("admin/" + name)
		if err := c.CreateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	code := func(name string, at int64) {
		if err := AddVerificationRecord(ctx, db, &schema.VerificationRecord{Owner: "acme", Name: name, Time: at}); err != nil {
			t.Fatal(err)
		}
	}
	ch("old", base.Unix())
	ch("live", base.Add(2*Grace).Unix())
	ch("lasting", 0)
	code("old", base.Add(-schema.CodeTTL).Unix())
	code("live", base.Add(2*Grace).Unix())
	code("lasting", 0)

	for _, at := range []time.Time{base.Add(Grace), base.Add(Grace + time.Second)} {
		pruneAll(t, db, at)
		kept := at.Equal(base.Add(Grace))
		_, err := orm.Get[schema.LoginChallenge](db, "admin/old")
		if (err == nil) != kept {
			t.Errorf("challenge at %v: %v", at, err)
		}
		_, err = orm.Get[schema.VerificationRecord](db, "acme/old")
		if (err == nil) != kept {
			t.Errorf("code at %v: %v", at, err)
		}
	}
	for _, n := range []string{"live", "lasting"} {
		if _, err := orm.Get[schema.LoginChallenge](db, "admin/"+n); err != nil {
			t.Errorf("challenge %s: %v", n, err)
		}
		if _, err := orm.Get[schema.VerificationRecord](db, "acme/"+n); err != nil {
			t.Errorf("code %s: %v", n, err)
		}
	}
}

func TestPrune(t *testing.T) {
	db := memDB(t)
	ctx := context.Background()
	now := base.Add(10 * Grace)
	dir := filepath.Join(t.TempDir(), "out")

	gone := refresh("gone", "", base.Unix())
	gone.RefreshToken, gone.Code, gone.CodeExpireIn = "secret-refresh", "secret-code", base.Unix()
	gone.Name = "secret-code"
	putToken(t, db, gone)
	putToken(t, db, refresh("live", "", now.Add(time.Hour).Unix()))
	putToken(t, db, refresh("f1", "f", base.Unix()))
	putToken(t, db, refresh("f2", "f", now.Add(time.Hour).Unix()))
	putToken(t, db, refresh("g1", "g", base.Unix()))
	putToken(t, db, refresh("g2", "g", base.Unix()))
	org := orm.New[schema.Organization](db)
	org.Owner, org.Name, org.Founder = "admin", "acme", "founder-id"
	org.SetId("admin/acme")
	if err := org.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	unfounded := orm.New[schema.Organization](db)
	unfounded.Owner, unfounded.Name = "admin", "bare"
	unfounded.SetId("admin/bare")
	if err := unfounded.CreateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	record := func(name, owner string, at time.Time, action ...string) {
		a := orm.New[schema.AuditLog](db)
		a.Owner, a.Organization, a.Name, a.CreatedTime = owner, owner, name, at.UTC().Format(time.RFC3339)
		a.SetId(owner + "/" + name)
		a.Object = `{"clientSecret":"secret-object","name":"x"}`
		a.Response = "secret-response, not JSON"
		if len(action) > 0 {
			a.Action = action[0]
		}
		if err := a.CreateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	record("old", "acme", now.Add(-AuditKeep-time.Second))
	record("edge", "acme", now.Add(-AuditKeep))
	record("ghost", "nobody", now.Add(-2*AuditKeep))
	record("bare", "bare", now.Add(-2*AuditKeep))
	record("consent", "acme", now.Add(-2*AuditKeep), schema.ActionConsentTraining)
	record("super", "acme", now.Add(-2*AuditKeep), schema.ActionSuperAdmin)
	record("rotate", "acme", now.Add(-2*AuditKeep), schema.ActionKeyRotate)
	record("carried", "acme", now.Add(-2*AuditKeep), "delete-organization")
	record("rule", "acme", now.Add(-2*AuditKeep), "update-permission")

	count := func(report []Pruned) (dead, removed int) {
		for _, r := range report {
			dead, removed = dead+r.Dead, removed+r.Removed
		}
		return
	}
	// Counting changes nothing.
	report, err := Prune(ctx, db, nil, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if d, r := count(report); d != 4 || r != 0 || !tokenThere(t, db, "secret-code") {
		t.Fatalf("count: dead=%d removed=%d", d, r)
	}

	report, err = Prune(ctx, db, nil, dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if d, r := count(report); d != 4 || r != 4 {
		t.Fatalf("prune: dead=%d removed=%d", d, r)
	}
	for name, kept := range map[string]bool{"secret-code": false, "g1": false, "g2": false, "live": true, "f1": true, "f2": true} {
		if tokenThere(t, db, name) != kept {
			t.Errorf("%s: there = %v", name, !kept)
		}
	}
	for id, kept := range map[string]bool{"acme/old": false, "acme/edge": true, "nobody/ghost": true, "bare/bare": true, "acme/consent": true,
		"acme/super": true, "acme/rotate": true, "acme/carried": true, "acme/rule": true} {
		if _, err := orm.Get[schema.AuditLog](db, id); (err == nil) != kept {
			t.Errorf("%s: %v", id, err)
		}
	}
	path := filepath.Join(dir, "tokens.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tokens.jsonl", "audit_logs.jsonl"} {
		file := filepath.Join(dir, name)
		held, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(held), "secret-") {
			t.Fatalf("%s holds a credential: %s", name, held)
		}
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s is open to others (%v)", name, err)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory is open to others (%v)", err)
	}
	lines := 0
	for s := bufio.NewScanner(strings.NewReader(string(data))); s.Scan(); lines++ {
	}
	if lines != 3 || report[0].Lines != 3 || len(report[0].SHA256) != 64 {
		t.Fatalf("lines=%d report=%+v", lines, report[0])
	}

	if err := errors.Join(os.Chmod(path, 0o644), os.Chmod(dir, 0o755)); err != nil {
		t.Fatal(err)
	}
	// A run after a stopped one: the unfinished line goes, nothing is lost or
	// written twice.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"id":"half`)
	_ = f.Close()
	again, err := Prune(ctx, db, nil, dir, now)
	if err != nil {
		t.Fatal(err)
	}
	for file, mode := range map[string]os.FileMode{path: 0o600, dir: 0o700} {
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s stayed open (%v)", file, err)
		}
	}
	if again[0].Lines != 3 || again[0].SHA256 != report[0].SHA256 {
		t.Fatalf("second run = %+v", again[0])
	}
}
