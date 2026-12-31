// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	wc "lux.network/connect/go/walletconnect"
	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
	"lux.network/crypto/pq/mldsa/mldsa65"
	"lux.network/crypto/evm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/authz"
	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"

	"hanzo.ai/iam/internal/testhttp"
)

// HTTP-level harness: every test drives the REAL registered router behind the REAL
// authz Guard, so it exercises the HTTP contract a wallet client sees — the
// envelope, the reachability, the store effects.

const (
	// key is a fixed secp256k1 private key, so the golden vector below is
	// reproducible rather than regenerated per run.
	key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	// addr is the lowercase EIP-191 address `key` recovers to.
	addr = "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
	// host is the brand login host every request arrives on.
	host = "hanzo.id"
)

func tctx() context.Context { return context.Background() }

func openTestDB(t *testing.T) orm.DB {
	t.Helper()
	_ = schema.Kinds() // force the schema init() (kind registration)
	db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
		Path:   filepath.Join(t.TempDir(), "wallet.db"),
		Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestGuardedProbeIsGated proves the Guard this harness installs is LIVE. Every
// other test here asserts a wallet route is reachable without a bearer; that
// only means something if a route on the Guard's scope is not.
func TestGuardedProbeIsGated(t *testing.T) {
	app, _ := newServer(t)
	if status, _ := get(t, app, guardedProbe); status != http.StatusUnauthorized {
		t.Fatalf("GET %s unauthenticated = %d, want 401 — the Guard is inert, so "+
			"the anonymous-reachability tests below prove nothing", guardedProbe, status)
	}
}

// guardedProbe is a route registered on the Guard's scope so the Guard in this
// harness has something to wrap. TestGuardedProbeIsGated asserts it 401s, which
// is what makes "the Guard is still installed" a checked fact rather than a
// comment — an inert Guard would let every wallet reachability test below pass
// for the wrong reason.
const guardedProbe = "/v1/iam/wallet-test-guarded"

// newServer registers the wallet surface exactly as routes.Route does: on the
// pre-authentication PUBLIC group, which holds no Guard — that is what makes it
// public, not the order it was registered in. The Guard is still installed, on
// its own group, so "anonymous reachability" is proved against the real
// fail-closed default and not around it.
func newServer(t *testing.T) (*zip.App, orm.DB) {
	t.Helper()
	db := openTestDB(t)
	lastDB = db
	app := zip.New(zip.Config{AppName: "iam-wallet-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	// The Guard is mounted the way routes.Route mounts it — on a group that holds
	// the routes it gates — and that group is given a route, so the Guard is live
	// rather than inert: guardedProbe really does 401 without a bearer
	// (TestGuardedProbeIsGated). Anonymous reachability of the wallet routes is
	// therefore proved against the real fail-closed default and not around it,
	// which is the whole point of installing a Guard in a wallet test.
	authed := app.Group("")
	authed.Use(authz.Guard(db))
	authed.Raw(http.MethodGet, guardedProbe, func(c *zip.Ctx) error {
		return c.JSON(http.StatusOK, map[string]string{"probe": "reached"})
	})
	app.Authorize(authz.Authorize)
	return app, db
}

// opts configures a seeded application + its organization.
type opts struct {
	name   string
	org    string
	signup bool
	secret string // "" → public (PKCE) client
	// orgChoice is the application's OrgChoiceMode; "create" founds each new
	// account an org of its own.
	orgChoice string
	// shared is the application's IsShared: it serves many orgs.
	shared bool
	// redirects is the application's RedirectUris, whose origins are the pages
	// a challenge may name (site).
	redirects []string
	// foreign is an application that is not the platform's.
	foreign bool
}

// seed creates the organization and application a wallet login routes through.
func seed(t *testing.T, db orm.DB, o opts) *schema.Application {
	t.Helper()
	if o.name == "" {
		o.name = "hanzo-cloud"
	}
	if o.org == "" {
		o.org = "hanzo"
	}
	org := orm.New[schema.Organization](db)
	org.Owner = "admin"
	org.Name = o.org
	org.DefaultAvatar = "https://cdn.hanzo.ai/avatar.png"
	org.SetId("admin/" + o.org)
	if err := org.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed org: %v", err)
	}

	a := orm.New[schema.Application](db)
	a.Owner = "admin"
	a.Name = o.name
	a.ClientId = o.name
	a.ClientSecret = o.secret
	a.Organization = o.org
	a.EnableSignUp = o.signup
	a.OrgChoiceMode = o.orgChoice
	a.IsShared = o.shared
	a.RedirectUris = o.redirects
	a.Platform = !o.foreign
	a.SetId("admin/" + o.name)
	if err := a.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed app: %v", err)
	}
	return a
}

// --- HTTP ---

// do drives one request through the registered router and returns the HTTP status
// and the decoded envelope. Both matter: the status proves an error still rides
// a 200, the envelope proves what the client reads.
func do(t *testing.T, app *zip.App, req *http.Request) (int, map[string]any) {
	t.Helper()
	resp, err := testhttp.Do(app, req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode %q (status %d): %v", string(raw), resp.StatusCode, err)
	}
	return resp.StatusCode, m
}

// get issues an anonymous GET against the brand host.
func get(t *testing.T, app *zip.App, path string) (int, map[string]any) {
	t.Helper()
	return getWith(t, app, path, nil)
}

// getWith issues an anonymous GET against the brand host with extra headers (e.g.
// a spoofed X-Forwarded-Host, to prove header-immunity). A "Host" key overrides
// the routed host.
func getWith(t *testing.T, app *zip.App, path string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.Host = host
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	return do(t, app, req)
}

// post issues a JSON POST against the brand host. Extra headers (Origin,
// Authorization, a different Host) ride in hdr.
func post(t *testing.T, app *zip.App, path string, body any, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	// A wallet verify carries the address a code proved, as a signup page's does,
	// unless the test states its own (`email`, even empty) to say otherwise.
	if m, ok := body.(map[string]any); ok && path == PathVerify {
		if _, stated := m["email"]; !stated {
			if name, _ := m["application"].(string); name != "" {
				if a, _ := store.GetApplicationByName(tctx(), lastDB, "admin", name); a != nil {
					body = proved(t, app, a, m)
				}
			}
		}
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Host = host
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	return do(t, app, req)
}

// --- the wallet client ---

// mintFor drives GET /v1/iam/web3/nonce and returns the challenge the wallet signs.
func mintFor(t *testing.T, app *zip.App, chain string) wc.LoginChallenge {
	t.Helper()
	return mintWith(t, app, chain, nil)
}

// mintWith is mintFor with extra request headers, so a test can mint under a
// spoofed X-Forwarded-Host and assert the challenge still binds to the true host.
func mintWith(t *testing.T, app *zip.App, chain string, hdr map[string]string) wc.LoginChallenge {
	t.Helper()
	return mintAt(t, app, "chain="+chain+"&address="+addr, hdr)
}

// mintAt drives GET /v1/iam/web3/nonce with the query and headers given, so a
// test can name a clientId and the Origin of the page asking.
func mintAt(t *testing.T, app *zip.App, query string, hdr map[string]string) wc.LoginChallenge {
	t.Helper()
	_, m := getWith(t, app, PathNonce+"?"+query, hdr)
	if m["status"] != "ok" {
		t.Fatalf("nonce: %v", m)
	}
	d, ok := m["data"].(map[string]any)
	if !ok {
		t.Fatalf("nonce data: %v", m["data"])
	}
	str := func(k string) string { s, _ := d[k].(string); return s }
	statement, expire, version := str("statement"), str("expirationTime"), str("version")
	return wc.LoginChallenge{
		Domain:         str("domain"),
		URI:            str("uri"),
		Statement:      &statement,
		Nonce:          str("nonce"),
		IssuedAt:       str("issuedAt"),
		ExpirationTime: &expire,
		Version:        &version,
	}
}

// signer is a wallet: a fixed secp256k1 key and the address it recovers to.
func signer(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := evm.HexToECDSA(key)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return k
}

// signWith renders the canonical CAIP-122 message for ch and signs it EIP-191,
// exactly as a browser wallet's personal_sign does. address is what goes on the
// message's signer line — a caller may pass a case/whitespace variant of the
// real address to probe canonicalization.
func signWith(t *testing.T, k *ecdsa.PrivateKey, ch wc.LoginChallenge, chain wc.Chain, address string) (message, signature string) {
	t.Helper()
	msg, err := wc.BuildSiwxMessage(wc.BuildParams{Challenge: ch, Address: address, Chain: chain})
	if err != nil {
		t.Fatalf("build message: %v", err)
	}
	sig, err := evm.Sign(wc.EIP191Digest(msg), k)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig[64] += 27 // wallets emit v as 27/28
	return msg, "0x" + hexOf(sig)
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

// body builds a verify request for a signed message.
func body(app *schema.Application, chain wc.Chain, address, message, signature string) map[string]any {
	return map[string]any{
		"application": app.Name,
		"chain":       string(chain),
		"scheme":      string(wc.SchemeSecp256k1EIP191),
		"address":     address,
		"message":     message,
		"signature":   signature,
	}
}

// signIn runs the whole flow: mint a nonce, sign it, verify. The happy path. A
// first-seen wallet carries the address a code proved, as it must; a wallet that is
// already linked ignores both.
func signIn(t *testing.T, app *zip.App, a *schema.Application) (int, map[string]any) {
	t.Helper()
	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	return post(t, app, PathVerify, proved(t, app, a, body(a, wc.ChainEVM, addr, msg, sig)), nil)
}

// mailbox is what IAM would have delivered: the newest one-time code sent to each
// address. A test binds it for its own length (useMail), so nothing outlives it.
type mailbox struct {
	mu   sync.Mutex
	code map[string]string
}

func (m *mailbox) Send(_ context.Context, msg otp.Message) error {
	digits := regexp.MustCompile(`\d{` + fmt.Sprint(otp.Length) + `}`).FindString(msg.Body)
	if digits == "" {
		return fmt.Errorf("no code in %q", msg.Body)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.code[msg.To] = digits
	return nil
}

var (
	box     *mailbox
	mailSeq int
	lastDB  orm.DB // the store of the server newServer made last
)

// useMail has IAM deliver into a mailbox for the length of t, and makes db able to
// digest a code (it needs the platform's signing cert, as production has).
func useMail(t *testing.T, db orm.DB) {
	t.Helper()
	seedCert(t, db)
	if box == nil {
		box = &mailbox{code: map[string]string{}}
		otp.BindSender(box)
		t.Cleanup(func() { otp.BindSender(nil); box = nil })
	}
}

// deliverTo has IAM send a one-time code to email for a sign-up through a — the send a
// signup page asks for — and returns the code it delivered.
func deliverTo(db orm.DB, a *schema.Application, email string, now time.Time) (string, error) {
	if err := otp.IssueFor(tctx(), db, oidc.CodePurpose(a), a.Organization, email, "203.0.113.9", nil, now); err != nil {
		return "", err
	}
	box.mu.Lock()
	defer box.mu.Unlock()
	return box.code[email], nil
}

// proved adds to a verify body an address and the code IAM sent to it. A body that
// already names an address keeps it.
func proved(t *testing.T, _ *zip.App, a *schema.Application, b map[string]any) map[string]any {
	t.Helper()
	if _, ok := b["email"]; ok {
		return b
	}
	mailSeq++
	email := fmt.Sprintf("holder%d@example.com", mailSeq)
	b["email"], b["code"] = email, codeTo(t, a, email)
	return b
}

// codeTo has IAM send a one-time code to email under a's org and returns it.
func codeTo(t *testing.T, a *schema.Application, email string) string {
	t.Helper()
	useMail(t, lastDB)
	code, err := deliverTo(lastDB, a, email, time.Now())
	if err != nil {
		t.Fatalf("send a code to %s: %v", email, err)
	}
	return code
}

// --- store assertions ---

func users(t *testing.T, db orm.DB) []*schema.User {
	t.Helper()
	all, err := orm.TypedQuery[schema.User](db).GetAll(tctx())
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	return all
}

func wallets(t *testing.T, db orm.DB) []*schema.Wallet {
	t.Helper()
	all, err := orm.TypedQuery[schema.Wallet](db).GetAll(tctx())
	if err != nil {
		t.Fatalf("list wallets: %v", err)
	}
	return all
}

func challenges(t *testing.T, db orm.DB) []*schema.Challenge {
	t.Helper()
	all, err := orm.TypedQuery[schema.Challenge](db).GetAll(tctx())
	if err != nil {
		t.Fatalf("list challenges: %v", err)
	}
	return all
}

// --- a real bearer, for the one branch that honors a session ---

// seedCert seeds the platform signing cert — what signs a token and keys a
// session — and returns its key.
func seedCert(t *testing.T, db orm.DB) *mldsa65.PrivateKey {
	t.Helper()
	// Once per store: a code is digested under this cert, so sending one seeds it,
	// and a test that seeds it too finds it there.
	if k, ok := certKeys.Load(db); ok {
		return k.(*mldsa65.PrivateKey)
	}
	_, k, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mldsa65: %v", err)
	}
	c := orm.New[schema.Cert](db)
	c.Owner = "admin" // a reserved signing-cert owner — the trust boundary
	c.Name = "cert-wallet"
	c.CryptoAlgorithm = schema.AlgMLDSA65
	keyring.Set(c.Name, string(pem.EncodeToMemory(&pem.Block{Type: "MLDSA65 PRIVATE KEY", Bytes: k.Bytes()})))
	c.SetId("admin/cert-wallet")
	if err := c.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	certKeys.Store(db, k)
	return k
}

// certKeys holds the signing key seedCert made for each store.
var certKeys sync.Map

// bearer seeds a signing cert + a user, and returns a token the authz Guard's
// verifier accepts for that user.
func bearer(t *testing.T, db orm.DB, a *schema.Application, org, name string) (*schema.User, string) {
	t.Helper()
	k := seedCert(t, db)

	u := orm.New[schema.User](db)
	u.Owner = org
	u.Name = name
	u.Type = "normal-user"
	u.SetId(org + "/" + name)
	if err := u.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	tok, err := oidc.NewMLDSASigner(k, "cert-wallet", "https://"+host).
		// The identity travels as one named value, so "openid" can only be the SCOPE.
		// It once sat in the username slot — six adjacent strings, and a scope became
		// a username silently. That is the whole reason Identity exists.
		Sign(a, oidc.Identity{Id: org + "/" + name, Name: name}, "openid", "", time.Hour, time.Now())
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return u, tok
}
