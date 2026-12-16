// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package factor_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/pkg/schema"
)

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	old, had := os.LookupEnv(key)
	_ = os.Unsetenv(key)
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func openPolicyDB(t *testing.T) orm.DB {
	t.Helper()
	_ = schema.Kinds()
	db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
		Path:   filepath.Join(t.TempDir(), "policy.db"),
		Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedPasskey(t *testing.T, db orm.DB, owner, name string, credID []byte) {
	t.Helper()
	row := orm.New[schema.WebauthnCredential](db)
	row.Owner = owner
	row.Name = schema.CredentialName(credID)
	row.User = owner + "/" + name
	row.CredentialId = credID
	row.SetId(owner + "/" + row.Name)
	if err := row.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed passkey: %v", err)
	}
}

func TestOrgRequires2FA_FailClosedDefaultAndOverrides(t *testing.T) {
	// Unset env MUST default to "admin,hanzo" (fail-closed out of the box).
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	for _, org := range []string{"admin", "ADMIN", "hanzo", "Hanzo", " hanzo "} {
		if !factor.OrgRequires2FA(org) {
			t.Errorf("OrgRequires2FA(%q) = false, want true under unset default", org)
		}
	}
	for _, org := range []string{"", "acme", "lux", "zoo"} {
		if factor.OrgRequires2FA(org) {
			t.Errorf("OrgRequires2FA(%q) = true, want false under unset default", org)
		}
	}

	// Custom list via env.
	t.Setenv(factor.EnvRequire2FAOrgs, "admin, hanzo, lux")
	if !factor.OrgRequires2FA("lux") {
		t.Error("OrgRequires2FA(lux) = false, want true")
	}
	if factor.OrgRequires2FA("acme") {
		t.Error("OrgRequires2FA(acme) = true, want false")
	}

	// Explicit empty disables built-in default orgs (per-org MfaItems still apply).
	t.Setenv(factor.EnvRequire2FAOrgs, "")
	if factor.OrgRequires2FA("admin") || factor.OrgRequires2FA("hanzo") {
		t.Error("explicit empty IAM_REQUIRE_2FA_ORGS should disable built-in org defaults")
	}
}

func TestRequiredFactors_MandatoryPolicyAndMachines(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	db := openPolicyDB(t)
	ctx := context.Background()

	// Human in admin with null org / empty MfaItems -> must enroll (TOTP or WebAuthn).
	adminHuman := &schema.User{Owner: "admin", Name: "z", Type: "normal-user", Email: "z@hanzo.ai"}
	if !factor.Mandatory(nil, adminHuman) {
		t.Fatal("admin human must be subject to mandatory 2FA even when org is nil")
	}
	missing, err := factor.RequiredFactors(ctx, db, nil, adminHuman)
	if err != nil || len(missing) == 0 {
		t.Fatalf("admin human with no 2FA: missing=%v err=%v, want non-empty", missing, err)
	}

	// Email MFA alone MUST NOT satisfy mandatory 2FA for admin/hanzo.
	adminHuman.MfaEmailEnabled = true
	if needs, err := factor.NeedsEnroll(ctx, db, nil, adminHuman); err != nil || !needs {
		t.Fatalf("email-only MFA must not satisfy admin mandatory 2FA: needs=%v err=%v", needs, err)
	}

	// User-level MfaItems override MUST NOT weaken built-in admin/hanzo mandate.
	adminHuman.MfaItems = []*schema.MfaItem{{Name: factor.App, Rule: "Optional"}}
	if needs, err := factor.NeedsEnroll(ctx, db, nil, adminHuman); err != nil || !needs {
		t.Fatalf("user MfaItems override must not bypass admin mandatory 2FA: needs=%v err=%v", needs, err)
	}
	adminHuman.MfaItems = nil

	// TOTP satisfies mandatory 2FA.
	adminWithTOTP := &schema.User{Owner: "admin", Name: "z", TotpSecret: "JBSWY3DPEHPK3PXP"}
	if needs, err := factor.NeedsEnroll(ctx, db, nil, adminWithTOTP); err != nil || needs {
		t.Fatalf("admin user with TOTP should satisfy mandatory 2FA: needs=%v err=%v", needs, err)
	}

	// WebAuthn passkey satisfies mandatory 2FA (and satisfies MfaItems sms/app Required).
	hanzoPasskey := &schema.User{Owner: "hanzo", Name: "woo"}
	seedPasskey(t, db, "hanzo", "woo", []byte("cred-woo-1"))
	orgSMS := &schema.Organization{Owner: "admin", Name: "hanzo", MfaItems: []*schema.MfaItem{{Name: factor.SMS, Rule: "Required"}}}
	if needs, err := factor.NeedsEnroll(ctx, db, orgSMS, hanzoPasskey); err != nil || needs {
		t.Fatalf("passkey user should satisfy hanzo mandatory 2FA + sms MfaItem: needs=%v err=%v", needs, err)
	}

	// Enabled SMS phone 2FA with phone number satisfies mandatory 2FA (google+phone).
	hanzoPhone := &schema.User{Owner: "hanzo", Name: "z", Phone: "+14155550100", MfaPhoneEnabled: true, PreferredMfaType: factor.SMS}
	if needs, err := factor.NeedsEnroll(ctx, db, orgSMS, hanzoPhone); err != nil || needs {
		t.Fatalf("phone-2FA user should satisfy mandatory 2FA: needs=%v err=%v", needs, err)
	}

	// Service accounts / machines in admin & hanzo are NEVER subject to human 2FA.
	for _, typ := range []string{schema.ServiceAccount, schema.Program} {
		sa := &schema.User{Owner: "hanzo", Name: "hanzo-cloud-rag", Type: typ}
		if factor.Mandatory(orgSMS, sa) {
			t.Errorf("machine user (%s) must not be subject to mandatory 2FA", typ)
		}
		if needs, err := factor.NeedsEnroll(ctx, db, orgSMS, sa); err != nil || needs {
			t.Errorf("machine user (%s) NeedsEnroll = (%v, %v), want (false, nil)", typ, needs, err)
		}
	}

	// Regular org without MfaItems is unaffected.
	acmeOrg := &schema.Organization{Owner: "admin", Name: "acme"}
	acmeUser := &schema.User{Owner: "acme", Name: "bob"}
	if factor.Mandatory(acmeOrg, acmeUser) {
		t.Error("regular org without MfaItems must not require 2FA")
	}
	if needs, err := factor.NeedsEnroll(ctx, db, acmeOrg, acmeUser); err != nil || needs {
		t.Errorf("regular org NeedsEnroll = (%v, %v), want (false, nil)", needs, err)
	}

	// Regular org WITH MfaItems Rule=Required IS enforced.
	acmeReq := &schema.Organization{Owner: "admin", Name: "acme", MfaItems: []*schema.MfaItem{{Name: factor.App, Rule: "Required"}}}
	if !factor.Mandatory(acmeReq, acmeUser) {
		t.Error("org with MfaItems Required must require 2FA")
	}
	if needs, err := factor.NeedsEnroll(ctx, db, acmeReq, acmeUser); err != nil || !needs {
		t.Errorf("org with MfaItems Required NeedsEnroll = (%v, %v), want (true, nil)", needs, err)
	}
}

func TestCanRemovePasskey(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	u := &schema.User{Owner: "hanzo", Name: "woo"}
	if factor.CanRemovePasskey(nil, u, 0) {
		t.Error("removing last passkey with no TOTP/SMS in hanzo must be refused")
	}
	if !factor.CanRemovePasskey(nil, u, 1) {
		t.Error("removing one of two passkeys must be allowed")
	}
	u.TotpSecret = "JBSWY3DPEHPK3PXP"
	if !factor.CanRemovePasskey(nil, u, 0) {
		t.Error("removing last passkey when TOTP is enrolled must be allowed")
	}
	acme := &schema.User{Owner: "acme", Name: "bob"}
	if !factor.CanRemovePasskey(&schema.Organization{Name: "acme"}, acme, 0) {
		t.Error("removing last passkey in optional org must be allowed")
	}
}
