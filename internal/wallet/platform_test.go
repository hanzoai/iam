// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"hanzo.ai/orm"
	wc "lux.network/connect/go/walletconnect"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
)

const portalPage = "https://portal.acme.example"

// signedFor signs in from the page at origin with a wallet a names, and answers the
// envelope and whether the answer carries a session at IAM.
func signedFor(t *testing.T, app *zip.App, a *schema.Application, origin string) (map[string]any, bool) {
	t.Helper()
	ch := mintAt(t, app, "chain=evm&address="+addr+"&clientId="+a.ClientId, map[string]string{"Origin": origin})
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	b, err := json.Marshal(proved(t, app, a, body(a, wc.ChainEVM, addr, msg, sig)))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", PathVerify, strings.NewReader(string(b)))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	resp, err := testhttp.Do(app, req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	return m, strings.Contains(resp.Header.Get("Set-Cookie"), sessions.CookieName)
}

// A wallet signs a message naming the page that asked. For an organization's page that
// is a sign-in to its application, and the page, which passes the signature on, gets no
// session at IAM for it. The platform's own pages do.
func TestVerify_OnlyThePlatformsPagesOpenASession(t *testing.T) {
	for _, c := range []struct {
		what     string
		platform bool
		origin   string
		opens    bool
	}{
		{"an organization's page", false, portalPage, false},
		{"the platform's page", true, portalPage, true},
		{"IAM's own page, for an organization's application", false, "", true},
	} {
		t.Run(c.what, func(t *testing.T) {
			app, db := newServer(t)
			seedCert(t, db)
			a := seed(t, db, opts{signup: true, redirects: []string{portalPage + "/callback"}})
			a.Platform = c.platform
			if err := a.UpdateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
			m, opened := signedFor(t, app, a, c.origin)
			if m["status"] != "ok" {
				t.Fatalf("the sign-in itself: %v", m)
			}
			if opened != c.opens {
				t.Errorf("a session at IAM: %v, want %v", opened, c.opens)
			}
		})
	}
}

// What an account still owes, a second factor or a new password, is given at IAM's page:
// it opens the session there, so it is not asked for on an organization's.
func TestVerify_AnOrganizationsPageIsNotGivenTheSecondFactor(t *testing.T) {
	app, db := newServer(t)
	seedCert(t, db)
	a := seed(t, db, opts{signup: true, redirects: []string{portalPage + "/callback"}})
	if m, _ := signedFor(t, app, a, portalPage); m["status"] != "ok" {
		t.Fatalf("the first sign-in: %v", m)
	}
	u, err := orm.Get[schema.User](db, users(t, db)[0].Key().Encode())
	if err != nil {
		t.Fatal(err)
	}
	u.PreferredMfaType = "app"
	if err := u.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	m, opened := signedFor(t, app, a, portalPage)
	if m["status"] != "error" || opened {
		t.Errorf("answered %v, session %v", m, opened)
	}
}
