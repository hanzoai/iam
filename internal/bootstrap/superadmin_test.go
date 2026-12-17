// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package bootstrap_test

import (
	"testing"

	policy "hanzo.ai/authz"
)

// A declaration never lowers a SuperAdmin. IsAdmin is what makes a row of the
// admin org one (schema.User.SuperAdmin), and the steady-state declaration of an
// account that says nothing about it reads as false: converging that declaration
// stripped the platform operator and voided every token they held, from a
// service token that is itself no SuperAdmin. Taking the role away is the users
// surface, by a SuperAdmin, which keeps the last one.
func TestUpsertUser_neverLowersASuperAdmin(t *testing.T) {
	app, db := boot(t)
	const create = `{"owner":"admin","name":"z","email":"op@hanzo.test","password":"their own","isAdmin":true}`
	if st, m := post(t, app, "/v1/iam/admin/users/upsert", svcToken, create); st != 200 {
		t.Fatalf("create: status=%d body=%v", st, m)
	}
	for name, body := range map[string]string{
		"omitted": `{"owner":"admin","name":"z","email":"op@hanzo.test","password":"their own"}`,
		"false":   `{"owner":"admin","name":"z","email":"op@hanzo.test","password":"their own","isAdmin":false}`,
	} {
		st, m := post(t, app, "/v1/iam/admin/users/upsert", svcToken, body)
		after := row(t, db, policy.AdminOrg, "z")
		if st != 400 {
			t.Errorf("%s: status = %d (%v), want 400", name, st, m)
		}
		if !after.SuperAdmin() || after.Epoch != 0 {
			t.Errorf("%s: SuperAdmin=%v epoch=%d — the declaration lowered the operator", name, after.SuperAdmin(), after.Epoch)
		}
	}
	// Stating the role the row holds is the steady state and still converges.
	if st, m := post(t, app, "/v1/iam/admin/users/upsert", svcToken, create); st != 200 || m["action"] != "updated" {
		t.Fatalf("steady state: status=%d body=%v", st, m)
	}
}
