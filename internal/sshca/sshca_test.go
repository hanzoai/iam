// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package sshca_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	gossh "golang.org/x/crypto/ssh"
	"lux.network/crypto/pq/mldsa/mldsa65"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/sshca"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const signingKid = "cert-sshca-test"

func TestMain(m *testing.M) {
	os.Setenv("IAM_ISSUER", "https://hanzo.id")
	os.Unsetenv("IAM_ISSUER_MAP")
	os.Unsetenv("IAM_DEV_HOST_RELATIVE")
	if err := oidc.InitIssuerResolver(); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

type testEnv struct {
	app   *zip.App
	db    orm.DB
	jwtSK *mldsa65.PrivateKey
	caPub gossh.PublicKey
	caPEM string
}

func newTestEnv(t *testing.T, configureCA bool) *testEnv {
	t.Helper()
	_ = schema.Kinds()

	_, jwtSK, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mldsa65: %v", err)
	}

	db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
		Path:   filepath.Join(t.TempDir(), "sshca.db"),
		Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	seedCert(t, db, "admin", signingKid, mldsaPEM(t, jwtSK))
	seedUser(t, db, "hanzo", "alice", "uuid-alice-123", "alice@hanzo.ai", true)
	seedMembership(t, db, "hanzo/alice", "zoo", "admin")

	// Seed a confidential app so client_credentials tokens resolve to an app principal.
	seedApp(t, db, "hanzo", "hanzo-bot", "bot-secret-1234567890")

	caPEM, caPub := genEd25519CA(t)
	if configureCA {
		t.Setenv(sshca.EnvPrivateKey, caPEM)
	} else {
		t.Setenv(sshca.EnvPrivateKey, "")
		t.Setenv(sshca.EnvPrivateKeyFile, "")
	}
	t.Setenv(sshca.EnvExtraPublicKeys, "")
	t.Setenv(sshca.EnvTokenAudiences, "")
	t.Setenv(sshca.EnvAllowedAudiences, "")

	app := zip.New(zip.Config{AppName: "sshca-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(app, db)
	if err := app.Build(); err != nil {
		t.Fatalf("build: %v", err)
	}
	return &testEnv{app: app, db: db, jwtSK: jwtSK, caPub: caPub, caPEM: caPEM}
}

func (e *testEnv) signToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(oidc.SigningMethodMLDSA65, claims)
	tok.Header["kid"] = signingKid
	s, err := tok.SignedString(e.jwtSK)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func (e *testEnv) humanToken(t *testing.T, aud, azp string, exp time.Time) string {
	t.Helper()
	return e.signToken(t, jwt.MapClaims{
		"tokenType":      "access-token",
		"iss":            "https://hanzo.id",
		"aud":            []string{aud},
		"azp":            azp,
		"owner":          "hanzo",
		"sub":            "uuid-alice-123",
		"name":           "alice",
		"email":          "alice@hanzo.ai",
		"email_verified": true,
		"scope":          "openid profile email write:repository",
		"iat":            time.Now().Add(-time.Minute).Unix(),
		"exp":            exp.Unix(),
	})
}

func (e *testEnv) do(t *testing.T, method, path, bearer string, body any) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	req.Host = "hanzo.id"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := testhttp.Do(e.app, req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, out
}

func TestSSHCA_FailClosedWhenUnconfigured(t *testing.T) {
	env := newTestEnv(t, false)

	// GET /v1/iam/ssh/ca must fail closed (503) when CA is not configured.
	status, _, body := env.do(t, http.MethodGet, sshca.PathCA, "", nil)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("GET %s unconfigured = %d (%s), want 503", sshca.PathCA, status, body)
	}

	// POST with valid human token must also fail closed (503).
	userPub, _ := genEd25519UserKey(t)
	tok := env.humanToken(t, "hanzo-git", "hanzo-cli", time.Now().Add(2*time.Hour))
	for _, ep := range []string{sshca.PathCertificate, sshca.PathCA} {
		status, _, body = env.do(t, http.MethodPost, ep, tok, map[string]any{
			"public_key": userPub,
		})
		if status != http.StatusServiceUnavailable {
			t.Fatalf("POST %s unconfigured = %d (%s), want 503", ep, status, body)
		}
	}
}

func TestSSHCA_PublicKeysAndRotation(t *testing.T) {
	env := newTestEnv(t, true)
	_, extraPub := genEd25519CA(t)
	extraLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(extraPub)))
	t.Setenv(sshca.EnvExtraPublicKeys, extraLine)

	// Public endpoint requires no bearer token.
	status, hdr, body := env.do(t, http.MethodGet, sshca.PathCA, "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d (%s), want 200", sshca.PathCA, status, body)
	}
	if cache := hdr.Get("Cache-Control"); cache != "public, max-age=900" {
		t.Errorf("unexpected discovery cache policy %q", cache)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d CA keys, want 2:\n%s", len(lines), body)
	}
	for i, line := range lines {
		if _, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line)); err != nil {
			t.Fatalf("line %d unreadable as authorized_key: %v", i, err)
		}
	}
}

func TestSSHCA_IssueAndVerifyForgeContract(t *testing.T) {
	env := newTestEnv(t, true)
	userPub, _ := genEd25519UserKey(t)
	tokExp := time.Now().Add(6 * time.Hour).Truncate(time.Second)
	tok := env.humanToken(t, "hanzo-cli", "hanzo-cli", tokExp)

	// Test both canonical POST /v1/iam/ssh/certificate and POST /v1/iam/ssh/ca.
	for _, ep := range []string{sshca.PathCertificate, sshca.PathCA} {
		t.Run(ep, func(t *testing.T) {
			status, _, body := env.do(t, http.MethodPost, ep, tok, map[string]any{
				"public_key":     userPub,
				"ttl":            "4h",
				"audience":       "hanzo-git",
				"source_address": "203.0.113.0/24, 198.51.100.7",
			})
			if status != http.StatusOK {
				t.Fatalf("POST %s = %d (%s), want 200", ep, status, body)
			}

			var res sshca.IssueResponse
			if err := json.Unmarshal(body, &res); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if res.Principal != "uuid-alice-123" {
				t.Fatalf("principal = %q, want uuid-alice-123", res.Principal)
			}
			if res.Serial == 0 {
				t.Fatal("serial must be non-zero")
			}

			// Verify certificate against hanzoai/git services/auth/sshcert.go invariants.
			parsed, _, _, _, err := gossh.ParseAuthorizedKey([]byte(res.Certificate))
			if err != nil {
				t.Fatalf("ParseAuthorizedKey(cert): %v", err)
			}
			cert, ok := parsed.(*gossh.Certificate)
			if !ok {
				t.Fatalf("parsed key is %T, want *ssh.Certificate", parsed)
			}
			if cert.CertType != gossh.UserCert {
				t.Fatalf("CertType = %d, want UserCert", cert.CertType)
			}
			if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "uuid-alice-123" {
				t.Fatalf("ValidPrincipals = %v, want [uuid-alice-123]", cert.ValidPrincipals)
			}
			if cert.ValidBefore == gossh.CertTimeInfinity || cert.ValidAfter == 0 {
				t.Fatalf("invalid validity window [%d, %d]", cert.ValidAfter, cert.ValidBefore)
			}
			life := time.Unix(int64(cert.ValidBefore), 0).Sub(time.Unix(int64(cert.ValidAfter), 0))
			if life > 24*time.Hour {
				t.Fatalf("cert life %s exceeds 24h forge ceiling", life)
			}

			checker := &gossh.CertChecker{
				IsUserAuthority: func(auth gossh.PublicKey) bool {
					return bytes.Equal(auth.Marshal(), env.caPub.Marshal())
				},
			}
			if err := checker.CheckCert("uuid-alice-123", cert); err != nil {
				t.Fatalf("CertChecker.CheckCert failed: %v", err)
			}

			wantExts := map[string]string{
				"name@hanzo.ai":           "alice",
				"email@hanzo.ai":          "alice@hanzo.ai",
				"email-verified@hanzo.ai": "true",
				"home@hanzo.ai":           "hanzo",
				"aud@hanzo.ai":            "hanzo-git",
				"client@hanzo.ai":         "hanzo-cli",
				"owner@hanzo.ai":          "hanzo",
				"scope@hanzo.ai":          "openid profile email write:repository",
			}
			for k, want := range wantExts {
				if got := cert.Extensions[k]; got != want {
					t.Errorf("ext[%q] = %q, want %q", k, got, want)
				}
			}
			if orgs := cert.Extensions["orgs@hanzo.ai"]; !strings.Contains(orgs, "hanzo:") || !strings.Contains(orgs, "zoo:admin") {
				t.Errorf("orgs@hanzo.ai = %q, want hanzo and zoo:admin", orgs)
			}
			// Least-privilege git transport: forwarding and pty extensions must be absent.
			for _, forbidden := range []string{"permit-port-forwarding", "permit-agent-forwarding", "permit-X11-forwarding", "permit-pty", "permit-user-rc"} {
				if _, exists := cert.Extensions[forbidden]; exists {
					t.Errorf("unexpected extension %q present on git cert", forbidden)
				}
			}
			if got := cert.CriticalOptions["source-address"]; got != "203.0.113.0/24,198.51.100.7" {
				t.Errorf("critical source-address = %q", got)
			}
		})
	}

	// Verify audit logs were written for both issuances.
	logs, err := orm.TypedQuery[schema.AuditLog](env.db).Filter("action", "ssh.cert.issue").GetAll(context.Background())
	if err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	if len(logs) != 2 {
		t.Fatalf("got %d audit logs, want 2", len(logs))
	}
}

func TestSSHCA_ClampsExpiryToTokenExp(t *testing.T) {
	env := newTestEnv(t, true)
	userPub, _ := genEd25519UserKey(t)
	tokExp := time.Now().Add(20 * time.Minute).Truncate(time.Second)
	tok := env.humanToken(t, "hanzo-git", "hanzo-cli", tokExp)

	status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key": userPub,
		"ttl":        "8h",
	})
	if status != http.StatusOK {
		t.Fatalf("POST = %d (%s), want 200", status, body)
	}
	var res sshca.IssueResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	parsed, _, _, _, err := gossh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	cert := parsed.(*gossh.Certificate)
	if int64(cert.ValidBefore) > tokExp.Unix() {
		t.Fatalf("cert ValidBefore=%d exceeds token exp=%d", cert.ValidBefore, tokExp.Unix())
	}
}

func TestSSHCA_SecurityRefusals(t *testing.T) {
	env := newTestEnv(t, true)
	userPub, _ := genEd25519UserKey(t)
	tok := env.humanToken(t, "hanzo-git", "hanzo-cli", time.Now().Add(2*time.Hour))

	// 1. Unauthenticated POST is 401 on both endpoints.
	for _, ep := range []string{sshca.PathCertificate, sshca.PathCA} {
		status, _, _ := env.do(t, http.MethodPost, ep, "", map[string]any{"public_key": userPub})
		if status != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s = %d, want 401", ep, status)
		}
	}

	// 2. Application/program token is 403.
	appTok := env.signToken(t, jwt.MapClaims{
		"tokenType": "access-token",
		"iss":       "https://hanzo.id",
		"aud":       []string{"hanzo-git"},
		"azp":       "hanzo-bot",
		"owner":     "hanzo",
		"sub":       "hanzo/hanzo-bot",
		"type":      schema.Program,
		"iat":       time.Now().Add(-time.Minute).Unix(),
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, appTok, map[string]any{"public_key": userPub}); status != http.StatusForbidden {
		t.Errorf("program token POST = %d (%s), want 403", status, body)
	}

	// 3. Disallowed token audience is 403.
	wrongAudTok := env.humanToken(t, "unrelated-third-party-app", "unrelated", time.Now().Add(time.Hour))
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, wrongAudTok, map[string]any{"public_key": userPub}); status != http.StatusForbidden {
		t.Errorf("wrong token audience POST = %d (%s), want 403", status, body)
	}

	// 4. NIST ECDSA user public key is rejected (400).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	ecPub, err := gossh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("ssh ecdsa pub: %v", err)
	}
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key": strings.TrimSpace(string(gossh.MarshalAuthorizedKey(ecPub))),
	}); status != http.StatusBadRequest {
		t.Errorf("NIST ECDSA key POST = %d (%s), want 400", status, body)
	}

	// 5. Private key pasted as public_key is rejected (400).
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key": env.caPEM,
	}); status != http.StatusBadRequest {
		t.Errorf("private key POST = %d (%s), want 400", status, body)
	}

	// 6. Excessive TTL (> 8h) is rejected (400).
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key": userPub,
		"ttl":        "25h",
	}); status != http.StatusBadRequest {
		t.Errorf("excessive TTL POST = %d (%s), want 400", status, body)
	}

	// 7. Malformed source_address is rejected (400).
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key":     userPub,
		"source_address": "not-a-cidr",
	}); status != http.StatusBadRequest {
		t.Errorf("bad source_address POST = %d (%s), want 400", status, body)
	}

	// 8. Disallowed target audience is rejected (400).
	if status, _, body := env.do(t, http.MethodPost, sshca.PathCertificate, tok, map[string]any{
		"public_key": userPub,
		"audience":   "evil-host",
	}); status != http.StatusBadRequest {
		t.Errorf("disallowed target audience POST = %d (%s), want 400", status, body)
	}
}

func TestSSHCA_KeyFromFile(t *testing.T) {
	env := newTestEnv(t, false)
	keyPath := filepath.Join(t.TempDir(), "ca_ed25519")
	if err := os.WriteFile(keyPath, []byte(env.caPEM), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	t.Setenv(sshca.EnvPrivateKeyFile, keyPath)

	status, _, body := env.do(t, http.MethodGet, sshca.PathCA, "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s with file key = %d (%s), want 200", sshca.PathCA, status, body)
	}
	pub, _, _, _, err := gossh.ParseAuthorizedKey(bytes.TrimSpace(body))
	if err != nil {
		t.Fatalf("parse returned key: %v", err)
	}
	if !bytes.Equal(pub.Marshal(), env.caPub.Marshal()) {
		t.Fatal("returned CA public key does not match key file")
	}
}

// ---- helpers ---------------------------------------------------------------

func genEd25519CA(t *testing.T) (string, gossh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	block, err := gossh.MarshalPrivateKey(priv, "test-ca")
	if err != nil {
		t.Fatalf("marshal ssh private key: %v", err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return string(pem.EncodeToMemory(block)), sshPub
}

func genEd25519UserKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sshPub))), priv
}

func mldsaPEM(t *testing.T, k *mldsa65.PrivateKey) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "MLDSA65 PRIVATE KEY",
		Bytes: k.Bytes(),
	}))
}

func seedCert(t *testing.T, db orm.DB, owner, name, privPEM string) {
	t.Helper()
	c := orm.New[schema.Cert](db)
	c.Owner, c.Name = owner, name
	c.Scope = "JWT"
	c.Type = "x509"
	c.CryptoAlgorithm = schema.AlgMLDSA65
	keyring.Set(name, privPEM)
	c.SetId(owner + "/" + name)
	if err := c.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if _, err := store.GetSigningCert(context.Background(), db, name); err != nil {
		t.Fatalf("verify seeded cert: %v", err)
	}
}

func seedUser(t *testing.T, db orm.DB, owner, name, id, email string, verified bool) {
	t.Helper()
	u := orm.New[schema.User](db)
	u.Id = id
	u.Owner = owner
	u.Name = name
	u.Email = store.NormalizeEmail(email)
	u.EmailVerified = verified
	u.SetId(owner + "/" + name)
	if err := u.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed user: %v", err)
	}
}

func seedMembership(t *testing.T, db orm.DB, userKey, org, role string) {
	t.Helper()
	m := orm.New[schema.Membership](db)
	m.Owner = org
	m.Name = strings.ReplaceAll(userKey, "/", "-") + "-" + org
	m.User = userKey
	m.Org = org
	m.Role = role
	m.SetId(org + "/" + m.Name)
	if err := m.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed membership: %v", err)
	}
}

func seedApp(t *testing.T, db orm.DB, owner, name, secret string) {
	t.Helper()
	a := orm.New[schema.Application](db)
	a.Owner = owner
	a.Name = name
	a.ClientId = name
	a.ClientSecret = secret
	a.Organization = owner
	a.SetId(owner + "/" + name)
	if err := a.CreateCtx(context.Background()); err != nil {
		t.Fatalf("seed app: %v", err)
	}
}

// A typed registry entry must not make HTTP credentials accessible through
// in-process command dispatch (the same invoke path used by ZIP tools).
func TestSSHCA_TypedHTTPOnly(t *testing.T) {
	env := newTestEnv(t, true)
	want := map[string][]string{
		"GET " + sshca.PathCA:               {"text/plain"},
		"POST " + sshca.PathCA:              {"public_key", "certificate", "ca_fingerprint"},
		"POST " + sshca.PathCertificate:     {"public_key", "certificate", "ca_fingerprint"},
		"POST " + oidc.PathRunnerCredential: {"organization", "credential", "subject"},
	}
	var spec struct {
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			Schemas map[string]json.RawMessage
		}
	}
	doc, err := json.Marshal(env.app.OpenAPISpec())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc, &spec); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range env.app.Commands() {
		key := cmd.Method + " " + cmd.Path
		fields, ok := want[key]
		if !ok {
			continue
		}
		delete(want, key)
		if cmd.Summary == "" {
			t.Errorf("%s missing summary", key)
		}
		raw := spec.Paths[cmd.Path][strings.ToLower(cmd.Method)]
		for name, schema := range spec.Components.Schemas {
			if bytes.Contains(raw, []byte("#/components/schemas/"+name+"\"")) {
				raw = append(raw, schema...)
			}
		}
		for _, field := range fields {
			if !bytes.Contains(raw, []byte(`"`+field+`"`)) {
				t.Errorf("%s missing %q in schema: %s", key, field, raw)
			}
		}
		if _, err := zip.LocalInvoke(context.Background(), cmd, nil, []byte("{}")); err == nil || !strings.Contains(err.Error(), "HTTP request required") {
			t.Errorf("%s direct invocation returned %v", key, err)
		}
	}
	for key := range want {
		t.Errorf("missing typed command %s", key)
	}
}

func TestSSHCA_QueryCannotReplaceBody(t *testing.T) {
	env := newTestEnv(t, true)
	key, _ := genEd25519UserKey(t)
	tok := env.humanToken(t, "hanzo-cli", "hanzo-cli", time.Now().Add(2*time.Hour))
	for _, path := range []string{sshca.PathCA, sshca.PathCertificate} {
		code, _, _ := env.do(t, http.MethodPost, path+"?public_key=invalid", tok, sshca.IssueRequest{PublicKey: key})
		if code != http.StatusOK {
			t.Errorf("%s: body key was not used, status %d", path, code)
		}
	}
}

// ZIP rejects faulty content codings before the HTTP handler sees any JSON.
// Even a valid plaintext request must never be retried as an unencoded body.
func TestSSHCA_TypedPostsRejectBadContentEncoding(t *testing.T) {
	env := newTestEnv(t, true)
	token := env.humanToken(t, "hanzo-cli", "hanzo-cli", time.Now().Add(2*time.Hour))
	key, _ := genEd25519UserKey(t)
	body, err := json.Marshal(sshca.IssueRequest{PublicKey: key})
	if err != nil {
		t.Fatal(err)
	}
	for path, payload := range map[string]string{
		sshca.PathCertificate:     string(body),
		sshca.PathCA:              string(body),
		oidc.PathRunnerCredential: `{"organization":"hanzo"}`,
	} {
		for coding, want := range map[string]int{"gzip": 400, "unsupported": 415} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
			req.Host = "hanzo.id"
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", coding)
			resp, err := testhttp.Do(env.app, req)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != want || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(`"certificate"`)) || bytes.Contains(raw, []byte(`"credential"`)) {
				t.Errorf("%s (%s): expected safe refusal %d, got %d", path, coding, want, resp.StatusCode)
			}
		}
	}
}
