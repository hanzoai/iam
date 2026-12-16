// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

func TestSignup_RejectsDisposableAndAnonymousEmails(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true})
	seedOrg(t, db, "hanzo")

	rejected := []struct {
		email string
		want  string
	}{
		{"hanzo-recon-01@skidder.wtf", schema.ErrDisposableEmail.Error()},
		{"abuse@tempmail.ai", schema.ErrDisposableEmail.Error()},
		{"abuse@emailnox.live", schema.ErrDisposableEmail.Error()},
		{"bulk@euploading.com", schema.ErrDisposableEmail.Error()},
		{"bulk@opick.my.id", schema.ErrDisposableEmail.Error()},
		{"bulk@gacormail.me", schema.ErrDisposableEmail.Error()},
		{"bulk@8m30mail.com", schema.ErrDisposableEmail.Error()},
		{"foo@a.b.skidder.wtf", schema.ErrDisposableEmail.Error()},
		{"USER@SKIDDER.WTF.", schema.ErrDisposableEmail.Error()},
		{"test@mailinator.com", schema.ErrDisposableEmail.Error()},
		{"x@anonaddy.me", schema.ErrDisposableEmail.Error()},
		{"foo@user.anonaddy.com", schema.ErrDisposableEmail.Error()},
		{"x@duck.com", schema.ErrDisposableEmail.Error()},
		{"x@simplelogin.co", schema.ErrDisposableEmail.Error()},
		{"a@[1.2.3.4]", schema.ErrInvalidEmail.Error()},
		{"a@localhost", schema.ErrInvalidEmail.Error()},
	}

	before := countUsers(t, db)
	for _, tc := range rejected {
		status, env := signupReq(t, app, map[string]string{
			"application":  "conf",
			"organization": "hanzo",
			"password":     "correct horse battery staple",
			"email":        tc.email,
		})
		if status != 400 || env["status"] != "error" {
			t.Errorf("signup(%q): status=%d env=%v, want 400 error", tc.email, status, env)
		}
		if env["msg"] != tc.want {
			t.Errorf("signup(%q): msg=%q, want %q", tc.email, env["msg"], tc.want)
		}
	}
	if after := countUsers(t, db); after != before {
		t.Fatalf("blocked signups created %d user(s)", after-before)
	}

	// Legitimate providers and non-matching domains remain allowed.
	allowed := []string{
		"alice@gmail.com",
		"bob@hanzo.ai",
		"carol@proton.me",
		"dave@privaterelay.appleid.com",
		"erin@notskidder.wtf",
		"frank@myduck.com",
	}
	for _, email := range allowed {
		status, env := signupReq(t, app, map[string]string{
			"application":  "conf",
			"organization": "hanzo",
			"password":     "correct horse battery staple",
			"email":        email,
		})
		if status != 200 || env["status"] != "ok" {
			t.Errorf("signup(%q): status=%d env=%v, want 200 ok", email, status, env)
		}
	}
}

func TestSignup_EnvOverrides(t *testing.T) {
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, signup: true})
	seedOrg(t, db, "hanzo")

	t.Setenv(schema.EnvBlockedEmailDomains, "custom-burner.example")
	t.Setenv(schema.EnvAllowedEmailDomains, "duck.com")

	status, env := signupReq(t, app, map[string]string{
		"application":  "conf",
		"organization": "hanzo",
		"password":     "correct horse battery staple",
		"email":        "attacker@sub.custom-burner.example",
	})
	if status != 400 || env["msg"] != schema.ErrDisposableEmail.Error() {
		t.Fatalf("env-blocked signup: status=%d env=%v, want 400 %q", status, env, schema.ErrDisposableEmail.Error())
	}

	status, env = signupReq(t, app, map[string]string{
		"application":  "conf",
		"organization": "hanzo",
		"password":     "correct horse battery staple",
		"email":        "ops-override@duck.com",
	})
	if status != 200 || env["status"] != "ok" {
		t.Fatalf("env-allowed signup: status=%d env=%v, want 200 ok", status, env)
	}
}

func TestSendVerificationCode_RejectsDisposableAndAnonymousEmails(t *testing.T) {
	sent := &fakeSender{}
	bindSender(t, sent)
	app, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret"})
	seedOrg(t, db, "hanzo")

	for _, tc := range []struct {
		email string
		want  string
	}{
		{"hanzo-recon-01@skidder.wtf", schema.ErrDisposableEmail.Error()},
		{"foo@sub.mailinator.com", schema.ErrDisposableEmail.Error()},
		{"USER@SKIDDER.WTF.", schema.ErrDisposableEmail.Error()},
		{"x@duck.com", schema.ErrDisposableEmail.Error()},
		{"x@simplelogin.co", schema.ErrDisposableEmail.Error()},
		{"a@[1.2.3.4]", schema.ErrInvalidEmail.Error()},
		{"a@localhost", schema.ErrInvalidEmail.Error()},
	} {
		status, env := sendCode(t, app, map[string]string{
			"dest":          tc.email,
			"type":          "email",
			"applicationId": "admin/conf",
		})
		if status != 400 || env["status"] != "error" {
			t.Errorf("sendCode(%q): status=%d env=%v, want 400 error", tc.email, status, env)
		}
		if env["msg"] != tc.want {
			t.Errorf("sendCode(%q): msg=%q, want %q", tc.email, env["msg"], tc.want)
		}
		if rec, _ := store.GetLatestVerificationRecord(context.Background(), db, "hanzo", store.NormalizeEmail(tc.email)); rec != nil {
			t.Errorf("sendCode(%q): persisted verification record despite refusal", tc.email)
		}
	}
	if len(sent.sent) != 0 {
		t.Fatalf("blocked verification codes sent %d message(s), want 0", len(sent.sent))
	}

	// Sign in with Apple relay and normal providers remain allowed.
	for _, email := range []string{"user@privaterelay.appleid.com", "alice@gmail.com"} {
		status, env := sendCode(t, app, map[string]string{
			"dest":          email,
			"type":          "email",
			"applicationId": "admin/conf",
		})
		if status != 200 || env["status"] != "ok" {
			t.Errorf("sendCode(%q): status=%d env=%v, want 200 ok", email, status, env)
		}
	}
}

func TestCodeSignup_RejectsDisposableEmailEvenWithCode(t *testing.T) {
	const addr = "hanzo-recon-01@skidder.wtf"
	app, db, _ := codeSignupServer(t, true)

	// Simulate an already-stored code to verify codeSignup fails closed on its own.
	if err := otp.Issue(tctx(), db, "hanzo", addr, "127.0.0.1", nil, time.Now()); err != nil {
		t.Fatalf("seed code: %v", err)
	}
	rec, err := store.GetLatestVerificationRecord(tctx(), db, "hanzo", addr)
	if err != nil || rec == nil {
		t.Fatalf("seeded code missing: %v", err)
	}

	for _, extra := range []map[string]any{nil, accepted} {
		m := codeLoginReq(t, app, addr, rec.Code, extra)
		if m["status"] != "error" || m["msg"] != schema.ErrDisposableEmail.Error() {
			t.Fatalf("codeLoginReq(%q, %v) = %v, want error %q", addr, extra, m, schema.ErrDisposableEmail.Error())
		}
	}
	if u, _ := store.GetSignupByEmail(tctx(), db, "hanzo", addr); u != nil {
		t.Fatal("code signup created an account for a disposable email")
	}
}

func TestPutAddress_RejectsDisposableEmail(t *testing.T) {
	app, db, a, _ := addressServer(t)
	u := walletMade(t, db, a, "wallet-user")
	tok := bearerOf(t, db, a, u, nil)

	for _, email := range []string{"hanzo-recon-01@skidder.wtf", "x@duck.com", "foo@user.anonaddy.com"} {
		status, env := putAddress(t, app, tok, addBody(email, "123456"))
		if status != 400 || env["status"] != "error" {
			t.Errorf("putAddress(%q): status=%d env=%v, want 400 error", email, status, env)
		}
		if env["msg"] != schema.ErrDisposableEmail.Error() {
			t.Errorf("putAddress(%q): msg=%q, want %q", email, env["msg"], schema.ErrDisposableEmail.Error())
		}
	}

	fresh, err := store.GetUserByName(tctx(), db, u.Owner, u.Name)
	if err != nil || fresh == nil {
		t.Fatalf("reload user: %v", err)
	}
	if fresh.Email != "" {
		t.Fatalf("disposable address was persisted on wallet user: %q", fresh.Email)
	}
}

func TestFederation_RejectsDisposableEmailAndAllowsAppleRelay(t *testing.T) {
	t.Run("disposable email rejected on provision", func(t *testing.T) {
		app, db := newServer(t)
		seedApp(t, db, appOpts{clientID: "webapp", signup: true, redirectURIs: []string{testRedirect}})
		m := newMockOIDC(t, fedGoogleCID)
		m.email = "hanzo-recon-01@skidder.wtf"
		seedOIDCProvider(t, db, "webapp", m)

		before := countUsers(t, db)
		q, cookie := beginAuthorize(t, app, "webapp", fedProvGoogle)
		m.mu.Lock()
		m.nonce = q.Get("nonce")
		m.mu.Unlock()

		loc := requireRedirect(t, callback(t, app, q.Get("state"), "idp-code-disp", cookie), testRedirect)
		cb := mustQuery(t, loc)
		if cb.Get("code") != "" {
			t.Fatalf("disposable federated email minted a code: %q", loc)
		}
		if cb.Get("error") != "access_denied" {
			t.Fatalf("error = %q, want access_denied", cb.Get("error"))
		}
		if !strings.Contains(cb.Get("error_description"), schema.ErrDisposableEmail.Error()) {
			t.Fatalf("error_description = %q, want %q", cb.Get("error_description"), schema.ErrDisposableEmail.Error())
		}
		if countUsers(t, db) != before {
			t.Fatal("federated disposable email provisioned a user")
		}
	})

	t.Run("privaterelay.appleid.com remains allowed", func(t *testing.T) {
		app, db := newServer(t)
		seedApp(t, db, appOpts{clientID: "webapp", signup: true, redirectURIs: []string{testRedirect}})
		m := newMockOIDC(t, fedGoogleCID)
		m.email = "real-user@privaterelay.appleid.com"
		seedOIDCProvider(t, db, "webapp", m)

		runOIDCLogin(t, app, db, m, "webapp", nil)
		u, err := store.GetUserByEmail(tctx(), db, "hanzo", "real-user@privaterelay.appleid.com")
		if err != nil || u == nil {
			t.Fatalf("Apple private relay user was not provisioned: u=%v err=%v", u, err)
		}
	})
}
