// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

func seedCert(t *testing.T, db orm.DB, owner, name, typ, alg, scope string) {
	t.Helper()
	row := orm.New[schema.Cert](db)
	model := row.Model
	row.Owner, row.Name, row.Type, row.CryptoAlgorithm, row.Scope = owner, name, typ, alg, scope
	row.Model = model
	row.SetId(owner + "/" + name)
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed cert %s/%s: %v", owner, name, err)
	}
}

func seedApp(t *testing.T, db orm.DB, owner, name, cert string) {
	t.Helper()
	row := orm.New[schema.Application](db)
	model := row.Model
	row.Owner, row.Name, row.Cert, row.ClientSecret = owner, name, cert, "keep-me"
	row.Model = model
	row.SetId(owner + "/" + name)
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed app %s/%s: %v", owner, name, err)
	}
}

func certOf(t *testing.T, db orm.DB, owner, name string) string {
	t.Helper()
	apps, err := orm.TypedQuery[schema.Application](db).Filter("Owner=", owner).Filter("Name=", name).GetAll(context.Background())
	if err != nil || len(apps) != 1 {
		t.Fatalf("read %s/%s: %v (%d rows)", owner, name, err, len(apps))
	}
	if apps[0].ClientSecret != "keep-me" {
		t.Fatalf("%s/%s lost its client secret", owner, name)
	}
	return apps[0].Cert
}

func recertRun(t *testing.T, db orm.DB, apply, reverse bool) string {
	t.Helper()
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := recertApplications(context.Background(), cmd, db, apply, reverse); err != nil {
		t.Fatalf("recert(apply=%v reverse=%v): %v", apply, reverse, err)
	}
	return out.String()
}

func recertFixture(t *testing.T) orm.DB {
	db := backfillDB(t)
	seedCert(t, db, "admin", "cert-hanzo", "x509", "RS256", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-mldsa65", "x509", "MLDSA65", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-pq", "jwk", schema.AlgMLDSA65, "JWT")
	seedCert(t, db, "admin", "cert-lux", "x509", "RS256", "JWT")
	// No twin yet: applications on cert-lux stay where they are.
	seedCert(t, db, "acme", "cert-acme", "x509", "RS256", schema.CertTenant)
	seedCert(t, db, "acme", "cert-hanzo", "x509", "RS256", schema.CertTenant)
	seedApp(t, db, "admin", "hanzo-id", "cert-hanzo")
	seedApp(t, db, "admin", "hanzo-ci", "cert-hanzo-mldsa65")
	seedApp(t, db, "admin", "hanzo-new", "cert-hanzo-pq")
	seedApp(t, db, "admin", "lux-id", "cert-lux")
	seedApp(t, db, "hanzo", "dcr-client", "cert-hanzo")
	seedApp(t, db, "acme", "acme-app", "cert-hanzo")
	return db
}

func TestRecertReportsAndWritesNothingByDefault(t *testing.T) {
	db := recertFixture(t)
	out := recertRun(t, db, false, false)
	if got := certOf(t, db, "admin", "hanzo-id"); got != "cert-hanzo" {
		t.Fatalf("a dry run moved an application to %s", got)
	}
	for _, want := range []string{"would move 3 of 6", "--apply", "cert-hanzo -> cert-hanzo-pq", "cert-hanzo-mldsa65 -> cert-hanzo-pq"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

func TestRecertMovesEveryOwnerAndLeavesTheRest(t *testing.T) {
	db := recertFixture(t)
	recertRun(t, db, true, false)
	for _, c := range []struct{ owner, name, want string }{
		{"admin", "hanzo-id", "cert-hanzo-pq"},
		{"admin", "hanzo-ci", "cert-hanzo-pq"},
		{"hanzo", "dcr-client", "cert-hanzo-pq"},
		{"admin", "hanzo-new", "cert-hanzo-pq"},
		{"admin", "lux-id", "cert-lux"},    // its twin does not exist
		{"acme", "acme-app", "cert-hanzo"}, // the organization's own cert of that name
	} {
		if got := certOf(t, db, c.owner, c.name); got != c.want {
			t.Errorf("%s/%s signs with %s, want %s", c.owner, c.name, got, c.want)
		}
	}
	if out := recertRun(t, db, true, false); !strings.Contains(out, "moved 0 of 6") {
		t.Errorf("a second run must change nothing:\n%s", out)
	}
}

func TestRecertReverseRestoresTheClassicalCert(t *testing.T) {
	db := recertFixture(t)
	recertRun(t, db, true, false)
	recertRun(t, db, true, true)
	// The first spelling's cert has a twin but is not what a rollback returns to.
	for _, c := range []struct{ owner, name, want string }{
		{"admin", "hanzo-id", "cert-hanzo"},
		{"hanzo", "dcr-client", "cert-hanzo"},
		{"admin", "hanzo-new", "cert-hanzo"},
		{"admin", "hanzo-ci", "cert-hanzo"},
		{"acme", "acme-app", "cert-hanzo"},
	} {
		if got := certOf(t, db, c.owner, c.name); got != c.want {
			t.Errorf("after reverse %s/%s signs with %s, want %s", c.owner, c.name, got, c.want)
		}
	}
}
