// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

// mount puts an ML-DSA-65 private JWK in the ring under a cert name, as the mounted
// signing-key directory does for a serving pod.
func mount(t *testing.T, name string) {
	t.Helper()
	sk, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	private, err := json.Marshal(policy.PrivateJWK(name, sk))
	if err != nil {
		t.Fatal(err)
	}
	keyring.Set(name, string(private))
	t.Cleanup(func() { keyring.Forget(name) })
}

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

func seedApp(t *testing.T, db orm.DB, owner, name, cert string) { seedAppIn(t, db, owner, "", name, cert) }

// seedAppIn seeds an application owned by owner that serves org: an organization's own
// application has the same owner and organization.
func seedAppIn(t *testing.T, db orm.DB, owner, org, name, cert string) {
	t.Helper()
	row := orm.New[schema.Application](db)
	model := row.Model
	row.Owner, row.Organization, row.Name, row.Cert, row.ClientSecret = owner, org, name, cert, "keep-me"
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
	// cert-lux has no twin in the fixture, so every forward run ends naming it.
	if err := recertApplications(context.Background(), cmd, db, apply, reverse); err != nil && (reverse || !strings.Contains(err.Error(), "cannot sign ML-DSA-65")) {
		t.Fatalf("recert(apply=%v reverse=%v): %v", apply, reverse, err)
	}
	return out.String()
}

func recertFixture(t *testing.T) orm.DB {
	db := backfillDB(t)
	seedCert(t, db, "admin", "cert-hanzo", "x509", "RS256", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-mldsa65", "MLDSA", "MLDSA65", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, "cert-hanzo-pq")
	seedCert(t, db, "admin", "cert-lux", "x509", "RS256", "JWT")
	// No twin yet: applications on cert-lux stay where they are.
	seedCert(t, db, "acme", "cert-acme", "jwk", "ML-DSA-65", schema.CertTenant)
	seedApp(t, db, "admin", "hanzo-id", "cert-hanzo")
	seedApp(t, db, "admin", "hanzo-ci", "cert-hanzo-mldsa65")
	seedApp(t, db, "admin", "hanzo-new", "cert-hanzo-pq")
	seedApp(t, db, "admin", "lux-id", "cert-lux")
	seedApp(t, db, "hanzo", "dcr-client", "cert-hanzo")
	seedAppIn(t, db, "acme", "acme", "acme-app", "cert-acme")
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
		{"acme", "acme-app", "cert-acme"}, // the organization's own cert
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
		{"acme", "acme-app", "cert-acme"},
	} {
		if got := certOf(t, db, c.owner, c.name); got != c.want {
			t.Errorf("after reverse %s/%s signs with %s, want %s", c.owner, c.name, got, c.want)
		}
	}
}

// A run that leaves an application on a classical cert with no twin fails, and says which.
func TestRecertFailsWhileAnApplicationHasNowhereToMove(t *testing.T) {
	db := recertFixture(t)
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := recertApplications(context.Background(), cmd, db, true, false)
	if err == nil || !strings.Contains(err.Error(), "1 applications cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want one stranded application", err)
	}
	if !strings.Contains(out.String(), "admin/lux-id  cert cert-lux:") {
		t.Errorf("the report does not name the stranded application:\n%s", out.String())
	}
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, "cert-lux-pq")
	if err := recertApplications(context.Background(), cmd, db, true, false); err != nil {
		t.Fatalf("with the twin present the run must succeed: %v", err)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux-pq" {
		t.Fatalf("lux-id signs with %s", got)
	}
}

// A twin whose key this process does not hold cannot sign, so no application moves onto it.
func TestRecertRefusesATwinThatCannotSign(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT") // row, no mounted key
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := recertApplications(context.Background(), cmd, db, true, false)
	if err == nil || !strings.Contains(err.Error(), "cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want the run to fail", err)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux" {
		t.Fatalf("lux-id moved to %s, a twin with no key", got)
	}
	if !strings.Contains(out.String(), "admin/lux-id  cert cert-lux -> cert-lux-pq refused") {
		t.Errorf("the report does not say the move was refused:\n%s", out.String())
	}
}

// Every application is read, however many there are.
func TestRecertReadsEveryPage(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, "cert-lux-pq")
	const n = 2*recertPage + 37
	for i := 0; i < n; i++ {
		seedApp(t, db, "bulk", fmt.Sprintf("client-%05d", i), "cert-hanzo")
	}
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := recertApplications(context.Background(), cmd, db, true, false); err != nil {
		t.Fatalf("recert: %v\n%s", err, out.String())
	}
	for _, i := range []int{0, recertPage - 1, recertPage, 2 * recertPage, n - 1} {
		if got := certOf(t, db, "bulk", fmt.Sprintf("client-%05d", i)); got != "cert-hanzo-pq" {
			t.Errorf("client %d signs with %s", i, got)
		}
	}
	if want := fmt.Sprintf("moved %d of %d", n+4, n+6); !strings.Contains(out.String(), want) {
		t.Errorf("report lacks %q:\n%s", want, out.String())
	}
	if out := recertRun(t, db, true, false); !strings.Contains(out, fmt.Sprintf("moved 0 of %d", n+6)) {
		t.Errorf("a second run must change nothing and still see every row:\n%s", out)
	}
}

// The gate asks every application whether it signs ML-DSA-65, whatever cert it names.
func TestRecertGateNamesEveryApplicationThatCannotSign(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, "cert-lux-pq")
	seedCert(t, db, "orga", "old-key", "MLDSA", "MLDSA65", schema.CertTenant)
	seedCert(t, db, "orgb", "rs-key", "x509", "RS256", schema.CertTenant)
	seedAppIn(t, db, "orga", "orga", "first-spelling", "old-key")
	seedAppIn(t, db, "orgb", "orgb", "rs", "rs-key")
	seedApp(t, db, "admin", "no-cert", "")
	seedApp(t, db, "admin", "wrong-case", "Cert-Hanzo-PQ")
	seedApp(t, db, "admin", "unknown", "cert-nowhere")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := recertApplications(context.Background(), cmd, db, true, false)
	if err == nil || !strings.Contains(err.Error(), "5 applications cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want five applications named", err)
	}
	for _, want := range []string{"orga/first-spelling", "orgb/rs", "admin/no-cert", "admin/wrong-case", "admin/unknown"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report does not name %s:\n%s", want, out.String())
		}
	}
	for _, ok := range []string{"hanzo-id", "lux-id"} {
		if got := certOf(t, db, "admin", ok); !strings.HasSuffix(got, "-pq") {
			t.Errorf("%s was not moved (%s)", ok, got)
		}
	}
}

// An organization's own cert that has the name of a platform twin is not moved onto.
func TestRecertDoesNotMoveAnOrganizationOntoItsOwnCertOfTheTwinsName(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "evil", "cert-lux-pq", "jwk", "ML-DSA-65", schema.CertTenant)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, "cert-lux-pq")
	seedApp(t, db, "evil", "app", "cert-lux")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := recertApplications(context.Background(), cmd, db, true, false)
	if err == nil {
		t.Fatalf("the squatted move must fail the run:\n%s", out.String())
	}
	if got := certOf(t, db, "evil", "app"); got != "cert-lux" {
		t.Fatalf("the application moved to %s", got)
	}
	if !strings.Contains(out.String(), "evil/app  cert cert-lux -> cert-lux-pq refused") {
		t.Errorf("the report does not say why:\n%s", out.String())
	}
}

// A twin whose mounted key is not the key its row publishes is refused: a pod that
// restarted over it would not boot, and one that did not would sign what nothing verifies.
func TestRecertRefusesATwinWhoseKeyIsNotTheOneItPublishes(t *testing.T) {
	db := recertFixture(t)
	other, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(policy.PublicJWK("cert-lux-pq", other.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	row := orm.New[schema.Cert](db)
	model := row.Model
	row.Owner, row.Name, row.Type, row.CryptoAlgorithm, row.Scope = "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT"
	row.Certificate = string(public)
	row.Model = model
	row.SetId("admin/cert-lux-pq")
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	mount(t, "cert-lux-pq")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := recertApplications(context.Background(), cmd, db, true, false); err == nil {
		t.Fatalf("the run must fail:\n%s", out.String())
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux" {
		t.Fatalf("lux-id moved to %s", got)
	}
	if !strings.Contains(out.String(), "is not the key the cert publishes") {
		t.Errorf("the report does not say why:\n%s", out.String())
	}
}
