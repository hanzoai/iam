// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package mfa_test

import (
	"context"
	"regexp"
	"sync"
	"testing"

	"hanzo.ai/iam/internal/mfa"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
)

type inbox struct {
	mu   sync.Mutex
	last string
}

func (b *inbox) Send(_ context.Context, m otp.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = m.Body
	return nil
}

func (b *inbox) code(t *testing.T) string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	code := regexp.MustCompile(`\b\d{6}\b`).FindString(b.last)
	if code == "" {
		t.Fatal("no code was sent")
	}
	return code
}

const proofPassword = "StrongPass!2026"

// enter signs in with the password and returns the directive and its challenge.
func enter(t *testing.T, h *harness, org, name string) (any, string) {
	t.Helper()
	_, m := h.do(t, "POST", oidc.PathLogin, "", `{"organization":"`+org+`","username":"`+name+`","password":"`+proofPassword+`","type":"code","clientId":"`+org+`-app","redirectUri":"https://app.hanzo.ai/cb"}`)
	if d, ok := m["data2"].(map[string]any); ok {
		c, _ := d["challenge"].(string)
		return m["data"], c
	}
	rows := live(t, h, org+"/"+name)
	if len(rows) == 0 {
		return m["data"], ""
	}
	return m["data"], rows[len(rows)-1].Name
}

// enrollApp sets up an authenticator on challenge c and finishes the sign-in.
func enrollApp(t *testing.T, h *harness, c string) (enable, finish map[string]any) {
	t.Helper()
	_, i := h.do(t, "POST", mfa.PathInitiate, c, `{"mfaType":"app"}`)
	s := dataString(i, "secret")
	if s == "" {
		return i, i
	}
	_, enable = h.do(t, "POST", mfa.PathEnable, c, `{"mfaType":"app","secret":"`+s+`","passcode":"`+totpNow(t, s)+`"}`)
	_, finish = h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+c+`"}`)
	return enable, finish
}

// A password alone never adds a factor to an account that already holds one: the one
// it holds answers first, and only then may another be set up.
func TestEnroll_needsTheFactorAlreadyHeld(t *testing.T) {
	for _, tc := range []struct{ org, holds string }{
		{"hanzo", factor.Email}, {"acme", factor.SMS}, {"acme", factor.Email},
	} {
		t.Run(tc.org+"/"+tc.holds, func(t *testing.T) {
			unsetEnv(t, factor.EnvRequire2FAOrgs)
			h := newHarness(t)
			box := &inbox{}
			otp.BindSender(box)
			t.Cleanup(func() { otp.BindSender(nil) })
			ctx := context.Background()
			seedOrgApp(t, h.db, tc.org, tc.org+"-app")
			if tc.org == "acme" {
				o, err := store.GetOrganizationByName(ctx, h.db, "acme")
				if err != nil {
					t.Fatal(err)
				}
				o.MfaItems = []*schema.MfaItem{{Name: "app", Rule: "Required"}}
				if err := o.UpdateCtx(ctx); err != nil {
					t.Fatal(err)
				}
			}
			seedPasswordUser(t, h.db, tc.org, "vic", proofPassword, false)
			u, err := store.GetUserByName(ctx, h.db, tc.org, "vic")
			if err != nil {
				t.Fatal(err)
			}
			u.Phone = "+14155550142"
			factor.Add(u, tc.holds, "")
			if err := factor.Prefer(u, tc.holds); err != nil {
				t.Fatal(err)
			}
			if err := u.UpdateCtx(ctx); err != nil {
				t.Fatal(err)
			}

			directive, c := enter(t, h, tc.org, "vic")
			if directive != oidc.NextMfa {
				t.Fatalf("password answered %v, want %s", directive, oidc.NextMfa)
			}
			if _, f := enrollApp(t, h, c); f["status"] == "ok" {
				t.Fatalf("a password alone added a factor: %v", f)
			}
			if n := countTokens(t, h.db); n != 0 {
				t.Fatalf("%d tokens minted from a password alone", n)
			}

			_, m := h.do(t, "POST", oidc.PathLogin, "", `{"challenge":"`+c+`","mfaType":"`+tc.holds+`","passcode":"`+box.code(t)+`"}`)
			if m["data"] != oidc.RequiredMfa || countTokens(t, h.db) != 0 {
				t.Fatalf("the proven factor answered %v, want %s and no token", m, oidc.RequiredMfa)
			}
			d, _ := m["data2"].(map[string]any)
			next, _ := d["challenge"].(string)
			if e, _ := enrollApp(t, h, next); e["status"] != "ok" {
				t.Fatalf("enrollment after proof refused: %v", e)
			}
		})
	}
}

// An enrollment left open cannot replace the factor its owner has since set up.
func TestEnroll_endsWhenTheAccountsFactorsChange(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)
	ctx := context.Background()
	seedOrgApp(t, h.db, "hanzo", "hanzo-app")
	seedPasswordUser(t, h.db, "hanzo", "vic", proofPassword, false)
	_, stale := enter(t, h, "hanzo", "vic")
	_, own := enter(t, h, "hanzo", "vic")
	if e, _ := enrollApp(t, h, own); e["status"] != "ok" {
		t.Fatalf("the owner's enrollment refused: %v", e)
	}
	before, _ := store.GetUserByName(ctx, h.db, "hanzo", "vic")
	tokens := countTokens(t, h.db)
	if e, f := enrollApp(t, h, stale); e["status"] == "ok" || f["status"] == "ok" {
		t.Fatalf("a stale enrollment was honoured: %v / %v", e, f)
	}
	after, _ := store.GetUserByName(ctx, h.db, "hanzo", "vic")
	if after.TotpSecret != before.TotpSecret || countTokens(t, h.db) != tokens {
		t.Fatal("a stale enrollment changed the account")
	}
}

func live(t *testing.T, h *harness, subject string) []*schema.LoginChallenge {
	t.Helper()
	rows, err := orm.TypedQuery[schema.LoginChallenge](h.db).
		Filter("Subject=", subject).Filter("Used=", false).GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rows
}
