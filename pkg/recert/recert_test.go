// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package recert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"path/filepath"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func newDB(t *testing.T) orm.DB {
	t.Helper()
	db, err := store.Open("sqlite", filepath.Join(t.TempDir(), "recert.db"), "")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedOrg(t *testing.T, db orm.DB, name string) {
	t.Helper()
	row := orm.New[schema.Organization](db)
	model := row.Model
	row.Owner, row.Name = policy.AdminOrg, name
	row.Model = model
	row.SetId(policy.AdminOrg + "/" + name)
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed org %s: %v", name, err)
	}
}

// run is Run with the output captured.
func run(db orm.DB, apply, reverse bool) (string, error) {
	var out bytes.Buffer
	err := Run(context.Background(), db, &out, apply, reverse)
	return out.String(), err
}

// hold puts an ML-DSA-65 private JWK in the ring under a cert name, as the mounted
// signing-key directory does for a serving pod, and returns its public JWK.
func hold(t *testing.T, name string) string {
	t.Helper()
	sk, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	private, err := json.Marshal(policy.PrivateJWK(name, sk))
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(policy.PublicJWK(name, sk.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	keyring.Set(name, string(private))
	t.Cleanup(func() { keyring.Forget(name) })
	return string(public)
}

// mount is hold and pins the public half in the row of that name, as the seeded rows carry it.
func mount(t *testing.T, db orm.DB, name string) {
	t.Helper()
	public := hold(t, name)
	row, err := orm.Get[schema.Cert](db, "admin/"+name)
	if err != nil {
		t.Fatalf("mount %s: no row: %v", name, err)
	}
	row.Certificate = public
	if err := row.UpdateCtx(context.Background()); err != nil {
		t.Fatalf("pin %s: %v", name, err)
	}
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

func seedApp(t *testing.T, db orm.DB, owner, name, cert string) {
	seedAppIn(t, db, owner, "", name, cert)
}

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
	out, err := run(db, apply, reverse)
	// cert-lux has no twin in the fixture, so every forward run ends naming it, and a
	// report ends saying what would move.
	if err != nil && !strings.Contains(err.Error(), "cannot sign ML-DSA-65") && !strings.Contains(err.Error(), "would move") {
		t.Fatalf("recert(apply=%v reverse=%v): %v", apply, reverse, err)
	}
	return out
}

func recertFixture(t *testing.T) orm.DB {
	db := newDB(t)
	seedOrg(t, db, "admin")
	seedCert(t, db, "admin", "cert-hanzo", "x509", "RS256", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-mldsa65", "MLDSA", "MLDSA65", "JWT")
	seedCert(t, db, "admin", "cert-hanzo-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-hanzo-pq")
	seedCert(t, db, "admin", "cert-lux", "x509", "RS256", "JWT")
	// No twin yet: applications on cert-lux stay where they are.
	seedApp(t, db, "admin", "hanzo-id", "cert-hanzo")
	seedApp(t, db, "admin", "hanzo-ci", "cert-hanzo-mldsa65")
	seedApp(t, db, "admin", "hanzo-new", "cert-hanzo-pq")
	seedApp(t, db, "admin", "lux-id", "cert-lux")
	seedApp(t, db, "hanzo", "dcr-client", "cert-hanzo")
	return db
}

func TestRecertReportsAndWritesNothingByDefault(t *testing.T) {
	db := recertFixture(t)
	out := recertRun(t, db, false, false)
	if got := certOf(t, db, "admin", "hanzo-id"); got != "cert-hanzo" {
		t.Fatalf("a dry run moved an application to %s", got)
	}
	for _, want := range []string{"would move 3 of 5", "cert-hanzo -> cert-hanzo-pq", "cert-hanzo-mldsa65 -> cert-hanzo-pq"} {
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
		{"admin", "lux-id", "cert-lux"}, // its twin does not exist
	} {
		if got := certOf(t, db, c.owner, c.name); got != c.want {
			t.Errorf("%s/%s signs with %s, want %s", c.owner, c.name, got, c.want)
		}
	}
	if out := recertRun(t, db, true, false); !strings.Contains(out, "moved 0 of 5") {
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
	} {
		if got := certOf(t, db, c.owner, c.name); got != c.want {
			t.Errorf("after reverse %s/%s signs with %s, want %s", c.owner, c.name, got, c.want)
		}
	}
}

// A run that leaves an application on a classical cert with no twin fails, and says which.
func TestRecertFailsWhileAnApplicationHasNowhereToMove(t *testing.T) {
	db := recertFixture(t)
	out, err := run(db, true, false)
	if err == nil || !strings.Contains(err.Error(), "1 applications cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want one stranded application", err)
	}
	if !strings.Contains(out, "admin/lux-id  cert cert-lux:") {
		t.Errorf("the report does not name the stranded application:\n%s", out)
	}
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	if out, err := run(db, true, false); err != nil {
		t.Fatalf("with the twin present the run must succeed: %v\n%s", err, out)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux-pq" {
		t.Fatalf("lux-id signs with %s", got)
	}
}

// A twin whose key this process does not hold cannot sign, so no application moves onto it.
func TestRecertRefusesATwinThatCannotSign(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT") // row, no mounted key
	out, err := run(db, true, false)
	if err == nil || !strings.Contains(err.Error(), "cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want the run to fail", err)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux" {
		t.Fatalf("lux-id moved to %s, a twin with no key", got)
	}
	if !strings.Contains(out, "admin/lux-id  cert cert-lux -> cert-lux-pq refused") {
		t.Errorf("the report does not say the move was refused:\n%s", out)
	}
}

// Every application is read, however many there are.
func TestRecertReadsEveryPage(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	const n = 2*recertPage + 37
	for i := 0; i < n; i++ {
		seedApp(t, db, "hanzo", fmt.Sprintf("client-%05d", i), "cert-hanzo")
	}
	out, err := run(db, true, false)
	if err != nil {
		t.Fatalf("recert: %v\n%s", err, out)
	}
	for _, i := range []int{0, recertPage - 1, recertPage, 2 * recertPage, n - 1} {
		if got := certOf(t, db, "hanzo", fmt.Sprintf("client-%05d", i)); got != "cert-hanzo-pq" {
			t.Errorf("client %d signs with %s", i, got)
		}
	}
	if want := fmt.Sprintf("moved %d of %d", n+4, n+5); !strings.Contains(out, want) {
		t.Errorf("report lacks %q:\n%s", want, out)
	}
	if out := recertRun(t, db, true, false); !strings.Contains(out, fmt.Sprintf("moved 0 of %d", n+5)) {
		t.Errorf("a second run must change nothing and still see every row:\n%s", out)
	}
}

// The gate asks every application whether it signs ML-DSA-65, whatever cert it names.
func TestRecertGateNamesEveryApplicationThatCannotSign(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	seedCert(t, db, "orga", "old-key", "MLDSA", "MLDSA65", schema.CertTenant)
	seedCert(t, db, "orgb", "rs-key", "x509", "RS256", schema.CertTenant)
	seedAppIn(t, db, "orga", "orga", "first-spelling", "old-key")
	seedAppIn(t, db, "orgb", "orgb", "rs", "rs-key")
	seedApp(t, db, "admin", "no-cert", "")
	seedApp(t, db, "admin", "wrong-case", "Cert-Hanzo-PQ")
	seedApp(t, db, "admin", "unknown", "cert-nowhere")
	out, err := run(db, true, false)
	if err == nil || !strings.Contains(err.Error(), "5 applications cannot sign ML-DSA-65") {
		t.Fatalf("err = %v, want five applications named", err)
	}
	for _, want := range []string{"orga/first-spelling", "orgb/rs", "admin/no-cert", "admin/wrong-case", "admin/unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not name %s:\n%s", want, out)
		}
	}
	for _, ok := range []string{"hanzo-id", "lux-id"} {
		if got := certOf(t, db, "admin", ok); !strings.HasSuffix(got, "-pq") {
			t.Errorf("%s was not moved (%s)", ok, got)
		}
	}
}

// An organization's application that names no cert that exists signs nothing today, so the
// cutover takes nothing from it and it does not hold the gate red; a platform application
// that names one still does, and an organization's application on its own classical cert is
// a casualty.
func TestRecertDoesNotHoldTheGateForAnOrganizationApplicationThatNamesNothing(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	seedAppIn(t, db, "orga", "orga", "no-cert", "")
	seedAppIn(t, db, "orga", "orga", "made-up", "cert-made-up")
	out, err := run(db, true, false)
	if err != nil {
		t.Fatalf("err = %v, want exit zero:\n%s", err, out)
	}
	for _, want := range []string{"orga/no-cert", "orga/made-up", "2 organization applications name no cert"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	seedCert(t, db, "orgb", "rs-key", "x509", "RS256", schema.CertTenant)
	seedAppIn(t, db, "orgb", "orgb", "rs", "rs-key")
	if out, err := run(db, true, false); err == nil || !strings.Contains(out, "orgb/rs") {
		t.Fatalf("an organization application on its own classical cert must hold the gate: %v\n%s", err, out)
	}
	seedApp(t, db, "admin", "no-cert", "")
	if _, err := run(db, true, false); err == nil {
		t.Fatal("a platform application that names no cert must hold the gate")
	}
}

// An organization's own cert that has the name of a platform twin is not moved onto.
func TestRecertDoesNotMoveAnOrganizationOntoItsOwnCertOfTheTwinsName(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "evil", "cert-lux-pq", "jwk", "ML-DSA-65", schema.CertTenant)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	seedApp(t, db, "evil", "app", "cert-lux")
	out, err := run(db, true, false)
	if err == nil {
		t.Fatalf("the squatted move must fail the run:\n%s", out)
	}
	if got := certOf(t, db, "evil", "app"); got != "cert-lux" {
		t.Fatalf("the application moved to %s", got)
	}
	if !strings.Contains(out, "evil/app  cert cert-lux -> cert-lux-pq refused") {
		t.Errorf("the report does not say why:\n%s", out)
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
	hold(t, "cert-lux-pq")
	out, err := run(db, true, false)
	if err == nil {
		t.Fatalf("the run must fail:\n%s", out)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux" {
		t.Fatalf("lux-id moved to %s", got)
	}
	if !strings.Contains(out, "is not the key the cert publishes") {
		t.Errorf("the report does not say why:\n%s", out)
	}
}

// A twin whose row publishes nothing is refused: with no key pinned, nothing says every
// pod holds the same one, and each would publish what its own mount has.
func TestRecertRefusesATwinThatPinsNoKey(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	hold(t, "cert-lux-pq")
	out, err := run(db, true, false)
	if err == nil {
		t.Fatalf("the run must fail:\n%s", out)
	}
	if got := certOf(t, db, "admin", "lux-id"); got != "cert-lux" {
		t.Fatalf("lux-id moved to %s", got)
	}
	if !strings.Contains(out, "publishes no key") {
		t.Errorf("the report does not say why:\n%s", out)
	}
}

// A pass over nothing reads as a pass, so a store with no admin organization or no
// application is refused.
func TestRecertRefusesAStoreThatIsNotTheIdentityStore(t *testing.T) {
	empty := newDB(t)
	if out, err := run(empty, false, false); err == nil || !strings.Contains(err.Error(), "no admin organization") {
		t.Fatalf("an empty store: err = %v\n%s", err, out)
	}
	noApps := newDB(t)
	seedOrg(t, noApps, "admin")
	if out, err := run(noApps, false, false); err == nil || !strings.Contains(err.Error(), "no applications") {
		t.Fatalf("a store with no application: err = %v\n%s", err, out)
	}
}

// A report that has moves to make is not a pass: only a store with nothing left to do is.
func TestRecertReportFailsWhileAnApplicationWouldMove(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	out, err := run(db, false, false)
	if err == nil || !strings.Contains(err.Error(), "would move") {
		t.Fatalf("a report with moves pending must fail: err = %v\n%s", err, out)
	}
	if out, err := run(db, true, false); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if out, err := run(db, false, false); err != nil {
		t.Fatalf("with nothing left to move and everything signing the report passes: %v\n%s", err, out)
	}
}

// An organization's own application is asked everything the token endpoint asks: its
// cert row is not enough without the organization, the issuer and the vault key.
func TestRecertAsksATenantApplicationWhatTheTokenEndpointAsks(t *testing.T) {
	db := recertFixture(t)
	seedCert(t, db, "admin", "cert-lux-pq", "jwk", "ML-DSA-65", "JWT")
	mount(t, db, "cert-lux-pq")
	// acme/acme-app names an ML-DSA-65 tenant cert, but this process has no vault,
	// no organization row and no issuer for it.
	seedCert(t, db, "acme", "cert-acme", "jwk", "ML-DSA-65", schema.CertTenant)
	seedAppIn(t, db, "acme", "acme", "acme-app", "cert-acme")
	out, err := run(db, false, false)
	if err == nil || !strings.Contains(out, "acme/acme-app") {
		t.Fatalf("a tenant application the process cannot sign for must be named: err = %v\n%s", err, out)
	}
}
