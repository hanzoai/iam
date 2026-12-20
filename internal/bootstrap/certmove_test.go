// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package bootstrap_test

import (
	"context"
	"encoding/json"
	"testing"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func pqCert(t *testing.T, db orm.DB, name string, mounted bool) {
	t.Helper()
	sk, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(policy.PublicJWK(name, sk.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	row := orm.New[schema.Cert](db)
	model := row.Model
	row.Owner, row.Name, row.Type, row.CryptoAlgorithm, row.Scope = "admin", name, schema.CertTypeJWK, schema.AlgJOSEMLDSA65, "JWT"
	row.Certificate = string(public)
	row.Model = model
	row.SetId("admin/" + name)
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mounted {
		private, err := json.Marshal(policy.PrivateJWK(name, sk))
		if err != nil {
			t.Fatal(err)
		}
		keyring.Set(name, string(private))
		t.Cleanup(func() { keyring.Forget(name) })
	}
}

// A document is re-asserted on a schedule. It must not name a cert the process cannot
// sign with for an application that signs today: that application would answer 500 and
// the next restart would refuse to boot.
func TestUpsertApplication_doesNotMoveASigningApplicationOntoACertItCannotSign(t *testing.T) {
	app, db := boot(t)
	pqCert(t, db, "cert-hanzo-pq", true)
	pqCert(t, db, "cert-other-pq", true)
	pqCert(t, db, "cert-keyless-pq", false)
	up := func(cert string) (int, map[string]any) {
		return post(t, app, "/v1/iam/admin/applications/upsert", svcToken,
			`{"organization":"hanzo","name":"hanzo-kms","clientId":"hanzo-kms","grantTypes":["client_credentials"],"cert":"`+cert+`"}`)
	}
	if st, m := up("cert-hanzo-pq"); st != 200 {
		t.Fatalf("create: status=%d body=%v", st, m)
	}
	if st, m := up("cert-keyless-pq"); st != 409 {
		t.Fatalf("a cert with no key held here: status=%d body=%v, want 409", st, m)
	}
	if st, m := up("cert-nowhere"); st != 409 {
		t.Fatalf("a cert nothing declares: status=%d body=%v, want 409", st, m)
	}
	if a, _ := store.GetApplicationByName(context.Background(), db, "admin", "hanzo-kms"); a == nil || a.Cert != "cert-hanzo-pq" {
		t.Fatalf("the refused document changed the cert: %+v", a)
	}
	if st, m := up("cert-other-pq"); st != 200 {
		t.Fatalf("a move between two certs that sign: status=%d body=%v", st, m)
	}
	if a, _ := store.GetApplicationByName(context.Background(), db, "admin", "hanzo-kms"); a == nil || a.Cert != "cert-other-pq" {
		t.Fatalf("the move did not land: %+v", a)
	}
}

// An application that does not sign now has nothing to protect: the document may name it
// a cert that does.
func TestUpsertApplication_aDocumentMayGiveANonSigningApplicationASigningCert(t *testing.T) {
	app, db := boot(t)
	pqCert(t, db, "cert-hanzo-pq", true)
	if st, m := post(t, app, "/v1/iam/admin/applications/upsert", svcToken,
		`{"organization":"hanzo","name":"hanzo-kms","clientId":"hanzo-kms","grantTypes":["client_credentials"],"cert":"cert-hanzo"}`); st != 200 {
		t.Fatalf("create on a cert that does not exist yet: status=%d body=%v", st, m)
	}
	if st, m := post(t, app, "/v1/iam/admin/applications/upsert", svcToken,
		`{"organization":"hanzo","name":"hanzo-kms","clientId":"hanzo-kms","cert":"cert-hanzo-pq"}`); st != 200 {
		t.Fatalf("move onto a cert that signs: status=%d body=%v", st, m)
	}
	if a, _ := store.GetApplicationByName(context.Background(), db, "admin", "hanzo-kms"); a == nil || a.Cert != "cert-hanzo-pq" {
		t.Fatalf("the move did not land: %+v", a)
	}
}

// A new application is born on the organization's ML-DSA-65 twin where the twin signs,
// and on the organization's own cert where it cannot: one born on a cert recert is about
// to retire is one more row for it to move.
func TestUpsertApplication_aNewApplicationIsBornOnTheTwinThatSigns(t *testing.T) {
	app, db := boot(t)
	pqCert(t, db, "cert-hanzo-pq", true)
	pqCert(t, db, "cert-lux-pq", false)
	for org, want := range map[string]string{"hanzo": "cert-hanzo-pq", "lux": "cert-lux", "zoo": "cert-zoo"} {
		name := org + "-born"
		if st, m := post(t, app, "/v1/iam/admin/applications/upsert", svcToken,
			`{"organization":"`+org+`","name":"`+name+`","clientId":"`+name+`","grantTypes":["client_credentials"]}`); st != 200 {
			t.Fatalf("%s: status=%d body=%v", org, st, m)
		}
		if a, _ := store.GetApplicationByName(context.Background(), db, "admin", name); a == nil || a.Cert != want {
			t.Fatalf("%s: born on %+v, want %s", org, a, want)
		}
	}
}
