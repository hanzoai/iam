// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"lux.network/crypto/pq/mldsa/mldsa65"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"

	"hanzo.ai/iam/internal/testhttp"
)

// HTTP-level test harness: register the whole OIDC surface on a fresh store and
// drive it through the real router (app.Fiber().Test), so every test exercises
// the HTTP contract a client sees — status codes, headers, redirects, bodies.

// sharedMLDSAKey is one ML-DSA-65 (FIPS 204) key reused across tests as the
// canonical post-quantum signing key.
var (
	sharedMLDSAOnce sync.Once
	sharedMLDSAVal  *mldsa65.PrivateKey
)

func sharedMLDSAKey(t *testing.T) *mldsa65.PrivateKey {
	t.Helper()
	sharedMLDSAOnce.Do(func() {
		_, sk, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		sharedMLDSAVal = sk
	})
	return sharedMLDSAVal
}

// sharedKey is one legacy RSA key reused across tests specifically exercising
// explicit legacy RSA interop.
var (
	sharedKeyOnce sync.Once
	sharedKeyVal  *rsa.PrivateKey
)

func sharedKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	sharedKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		sharedKeyVal = k
	})
	return sharedKeyVal
}

// allowLegacyClassicalForTest enables legacy classical crypto for the duration
// of one test and restores Pure-PQ default on cleanup.
func allowLegacyClassicalForTest(t *testing.T) {
	t.Helper()
	prev := CurrentCryptoPolicy()
	SetCryptoPolicy(CryptoPolicy{AllowLegacyClassicalCrypto: true})
	t.Cleanup(func() { SetCryptoPolicy(prev) })
}

// appOpts configures a seeded OAuth application.
type appOpts struct {
	clientID     string
	secret       string // "" → public (PKCE) client
	redirectURIs []string
	refreshHours float64
	shared       bool     // IsShared → accepts users from any org
	signup       bool     // EnableSignUp → the app allows new-account creation
	codeSignin   bool     // EnableCodeSignin → the app allows sign-in by emailed/texted code
	orgChoice    string   // OrgChoiceMode → "" none, "create" = self-serve org creation
	grants       []string // declared OAuth grants; a grant absent here is refused
	signin       string   // SigninUrl → where the application says its people sign in
	platform     bool     // one the platform itself declares, not a tenant's registration
	scopes       []string // Scopes the application holds: what a forge scope in a request is held to
	noSession    bool     // disables EnableSigninSession (apps keep silent session by default in tests)
	homepage     string   // HomepageUrl → the application's home page
}

// tctx is the background context used by the test seed helpers.
func tctx() context.Context { return context.Background() }

// newServer registers the full OIDC surface on a fresh SQLite store.
func newServer(t *testing.T) (*zip.App, orm.DB) {
	t.Helper()
	db := openTestDB(t)
	app := zip.New(zip.Config{AppName: "iam-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	// The whole OIDC surface is the pre-authentication PUBLIC group; a root
	// (empty-prefix) router registers it at its absolute paths, no Guard.
	Route(app.Group(""), db)
	return app, db
}

// seedMLDSACert creates a named post-quantum MLDSA65 signing cert holding the
// shared ML-DSA-65 key (canonical default).
func seedMLDSACert(t *testing.T, db orm.DB, name string) {
	t.Helper()
	c := orm.New[schema.Cert](db)
	c.Owner = "admin"
	c.Name = name
	c.CryptoAlgorithm = schema.AlgMLDSA65
	keyring.Set(name, base64.StdEncoding.EncodeToString(sharedMLDSAKey(t).Bytes()))
	c.SetId("admin/" + name)
	if err := c.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed mldsa cert: %v", err)
	}
}

// seedRSACert creates a named legacy RS256 signing cert with explicit
// LegacyInterop opt-in, for tests exercising legacy RSA interop.
func seedRSACert(t *testing.T, db orm.DB, name string) {
	t.Helper()
	c := orm.New[schema.Cert](db)
	c.Owner = "admin"
	c.Name = name
	c.CryptoAlgorithm = "RS256"
	c.LegacyInterop = true
	keyring.Set(name, rsaKeyToPEM(t, sharedKey(t))) // deployment-supplied; the row never carries it
	c.SetId("admin/" + name)
	if err := c.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
}

// seedApp creates an application (org "hanzo") with the given options and a
// shared post-quantum MLDSA65 cert.
func seedApp(t *testing.T, db orm.DB, o appOpts) *schema.Application {
	t.Helper()
	seedMLDSACert(t, db, "cert-"+o.clientID)
	a := orm.New[schema.Application](db)
	a.Owner = "admin"
	a.Name = o.clientID
	a.ClientId = o.clientID
	a.ClientSecret = o.secret
	a.Organization = "hanzo"
	a.Cert = "cert-" + o.clientID
	a.EnablePassword = true
	a.EnableSigninSession = !o.noSession
	a.EnableSignUp = o.signup
	a.EnableCodeSignin = o.codeSignin
	a.ExpireInHours = 1
	a.RefreshExpireInHours = o.refreshHours
	a.RedirectUris = o.redirectURIs
	a.HomepageUrl = o.homepage
	a.IsShared = o.shared
	a.OrgChoiceMode = o.orgChoice
	a.GrantTypes = o.grants
	a.SigninUrl = o.signin
	a.Platform = o.platform
	for _, n := range o.scopes {
		a.Scopes = append(a.Scopes, &schema.ScopeItem{Name: n})
	}
	a.SetId("admin/" + o.clientID)
	if err := a.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed app: %v", err)
	}
	return a
}

// --- HTTP helpers ---

func formReq(method, path string, form url.Values) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = "hanzo.id"
	return req
}

func formReqNoBody(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Host = "hanzo.id"
	return req
}

func jsonReq(method, path string, body any) *http.Request {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "hanzo.id"
	return req
}

// fromPage marks req as a browser marks a request the issuer's own page makes:
// same-origin fetch metadata, which sessions.Forgeable requires before the session
// cookie may authorize a write.
func fromPage(req *http.Request) *http.Request {
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return req
}

// navigate marks req as a top-level browser navigation another site sent the
// browser on — a relying party's sign-out link.
func navigate(req *http.Request) *http.Request {
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	return req
}

func do(t *testing.T, app *zip.App, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	resp, err := testhttp.Do(app, req)
	if err != nil {
		t.Fatalf("test request %s %s: %v", req.Method, req.URL.Path, err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func decode(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode json %q: %v", string(body), err)
	}
	return m
}

// loginForCode drives POST /v1/iam/login (type=code) and returns the minted
// authorization code from the Response envelope.
func loginForCode(t *testing.T, app *zip.App, f map[string]string) (string, *http.Response, []byte) {
	t.Helper()
	f["type"] = "code"
	resp, body := do(t, app, jsonReq("POST", PathLogin, f))
	m := decode(t, body)
	code, _ := m["data"].(string)
	return code, resp, body
}

// exchangeCode drives POST /v1/iam/oauth/token for the authorization_code grant.
func exchangeCode(t *testing.T, app *zip.App, form url.Values) (*http.Response, map[string]any) {
	t.Helper()
	form.Set("grant_type", "authorization_code")
	resp, body := do(t, app, formReq("POST", PathToken, form))
	return resp, decode(t, body)
}
