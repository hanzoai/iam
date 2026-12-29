// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"hanzo.ai/account"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential: an organization's administrator mints it for the service account
// `<org>-runner`, and the runner exchanges it for the access token the Factory accepts a
// runner on. Driven through the real router, as the agent tests are.

const testRunnerClient = "hanzo-git"

// factorySubject is what the Factory binds to an account it holds for an IAM subject: a
// UUID (models/user IAMPersonSubject), and nothing else IAM issues.
var factorySubject = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// offerRunners makes testRunnerClient the application runner credentials are issued
// through, declared the way a provision document derives it: the jwt-bearer grant.
func offerRunners(t *testing.T, db orm.DB) *schema.Application {
	t.Helper()
	t.Setenv(envRunnerClient, testRunnerClient)
	return seedApp(t, db, appOpts{clientID: testRunnerClient, grants: []string{grantTypeAssertion}})
}

// grantRole makes user (an owner/name key) hold role in org by an org-wide membership: the
// authority a runner credential is minted on.
func grantRole(t *testing.T, db orm.DB, user, org, role string) {
	t.Helper()
	if _, err := store.EnsureMembership(tctx(), db, user, org, role); err != nil {
		t.Fatal(err)
	}
}

// mintRunner posts the mint as the holder of bearer ("" for none).
func mintRunner(t *testing.T, app *zip.App, bearer, body string) (*http.Response, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", PathRunnerCredential, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "hanzo.id"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, raw := do(t, app, req)
	return resp, decode(t, raw)
}

// runnerOf mints acme's credential as acme/alice, an administrator and acme's owner, seeded
// when she is not already.
func runnerOf(t *testing.T, app *zip.App, db orm.DB, runnerApp *schema.Application) map[string]any {
	t.Helper()
	alice, _ := store.GetUserByName(tctx(), db, testAgentOrg, "alice")
	if alice == nil {
		seedApprover(t, db, testAgentOrg, "alice", testAgentHint, true, true)
		alice, _ = store.GetUserByName(tctx(), db, testAgentOrg, "alice")
	}
	grantRole(t, db, testAgentOrg+"/alice", testAgentOrg, store.RoleOwner)
	resp, m := mintRunner(t, app, bearerOf(t, db, runnerApp, alice, nil), `{"organization":"acme"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("mint: %d %v", resp.StatusCode, m)
	}
	return m
}

// payloadOf is the claims a compact JWS carries, as written.
func payloadOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// exchangeRunner presents a credential as the broker does: jwt-bearer with the Factory as
// resource and `runner` as scope.
func exchangeRunner(t *testing.T, app *zip.App, credential string) (*http.Response, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {grantTypeAssertion}, "assertion": {credential},
		"resource": {testRunnerClient}, "scope": {"runner"},
	}
	resp, body := do(t, app, formReq("POST", PathToken, form))
	return resp, decode(t, body)
}

func runnerAccounts(t *testing.T, db orm.DB) []*schema.User {
	return agentAccounts(t, db, testAgentOrg)
}

// An administrator mints; the exchange answers the token the Factory reads, with exactly
// the claims it reads, and the account stays a plain member.
func TestRunnerMint_TheExchangeYieldsTheForgesToken(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	clock := pinClock(t)
	minted := runnerOf(t, app, db, runnerApp)

	regID := minted["id"].(string)
	subject, _ := minted["subject"].(string)
	if !validRegistrationID(regID) || !factorySubject.MatchString(subject) {
		t.Fatalf("mint answered %v", minted)
	}
	until, err := time.Parse(time.RFC3339, minted["expires"].(string))
	if err != nil || until.Unix() != clock.Add(agentAssertionTTL).Unix() {
		t.Errorf("expires = %v", minted["expires"])
	}

	// One account, a service account of the org, an agent's shape, and not an
	// administrator: the role the Factory reads is the token's word, not the account's.
	sas := runnerAccounts(t, db)
	if len(sas) != 1 || sas[0].Name != "acme-runner" || sas[0].Tag != regID || sas[0].IsAdmin || !sas[0].Machine() || sas[0].PasswordHash != "" {
		t.Fatalf("accounts = %+v", sas)
	}
	if sas[0].Id != subject {
		t.Errorf("the account's id = %q, the mint's subject = %q", sas[0].Id, subject)
	}

	// The broker's exchange; the request's scope and resource are not what is signed.
	form := url.Values{
		"grant_type": {grantTypeAssertion}, "assertion": {minted["credential"].(string)},
		"resource": {"https://elsewhere.example"}, "scope": {"openid read:admin write:admin"},
	}
	resp, body := do(t, app, formReq("POST", PathToken, form))
	tok := decode(t, body)
	if resp.StatusCode != 200 || tok["scope"] != "runner" || tok["expires_in"] != float64(600) || tok["token_type"] != "Bearer" {
		t.Fatalf("exchange: %d %v", resp.StatusCode, tok)
	}
	for _, k := range []string{"refresh_token", "id_token", "identity_assertion"} {
		if _, ok := tok[k]; ok {
			t.Errorf("the exchange carries %s", k)
		}
	}
	access := tok["access_token"].(string)

	// It verifies under IAM's keys.
	if _, err := parseToken(tctx(), db, access); err != nil {
		t.Fatalf("the token does not verify under IAM's key set: %v", err)
	}
	// Signed under what main signs with (ML-DSA-65), and no claim is null.
	if hdr, _ := base64.RawURLEncoding.DecodeString(strings.Split(access, ".")[0]); !strings.Contains(string(hdr), `"`+algMLDSA65+`"`) {
		t.Errorf("header = %s, want alg %s", hdr, algMLDSA65)
	}
	p := payloadOf(t, access)
	for k, v := range p {
		if v == nil {
			t.Errorf("claim %s is null", k)
		}
	}
	if p["iss"] != "https://hanzo.id" || p["sub"] != subject || p["tokenType"] != "access-token" {
		t.Errorf("iss/sub/tokenType = %v/%v/%v", p["iss"], p["sub"], p["tokenType"])
	}
	if aud, _ := p["aud"].([]any); len(aud) != 1 || aud[0] != testRunnerClient || p["azp"] != testRunnerClient {
		t.Errorf("aud/azp = %v/%v", p["aud"], p["azp"])
	}
	if p["owner"] != "acme" || p["organization"] != "acme" || p["scope"] != "runner" {
		t.Errorf("owner/organization/scope = %v/%v/%v", p["owner"], p["organization"], p["scope"])
	}
	if p["name"] != "acme-runner" || p["billing_account"] != account.Org("acme").String() {
		t.Errorf("name/billing_account = %v/%v", p["name"], p["billing_account"])
	}
	// User-shaped: the Factory reads a `program` token as an application's. Nobody acts
	// for it, and it is no impersonation.
	for _, k := range []string{"type", "act", "imp", "assumed", "email"} {
		if _, ok := p[k]; ok {
			t.Errorf("the token carries %s = %v", k, p[k])
		}
	}
	// The one org it acts for, first, with the role the Factory asks for: nothing else.
	orgs, _ := p["orgs"].([]any)
	if len(orgs) != 1 {
		t.Fatalf("orgs = %v", p["orgs"])
	}
	if o, _ := orgs[0].(map[string]any); o["org"] != "acme" || o["role"] != "admin" {
		t.Errorf("orgs[0] = %v", orgs[0])
	}
	// The marker: for == the first of orgs, the credential's own id.
	mark, _ := p["hanzo_runner"].(map[string]any)
	if len(mark) != 3 || mark["for"] != "acme" || mark["kind"] != "org" || mark["id"] != regID {
		t.Errorf("hanzo_runner = %v", p["hanzo_runner"])
	}
	if exp := time.Unix(int64(p["exp"].(float64)), 0).Sub(time.Unix(int64(p["iat"].(float64)), 0)); exp != 10*time.Minute {
		t.Errorf("lifetime = %s, want 10m", exp)
	}

	// A resource server that reads it with the shared authz claims, as cloud and Base do,
	// sees a program holding the org's role and not the org's administrator.
	var read policy.Claims
	raw, _ := json.Marshal(p)
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}
	if read.Runner == nil || !read.Machine() || read.OrgAdmin("acme") || read.Sudo() || read.Home() != "acme" {
		t.Errorf("authz reads the runner as machine=%v orgAdmin=%v sudo=%v home=%q", read.Machine(), read.OrgAdmin("acme"), read.Sudo(), read.Home())
	}

	// The marker is the Factory's alone: no IAM verifier takes the token as a bearer,
	// whatever its audience says and whoever its subject is.
	if _, err := VerifyToken(tctx(), db, access); err == nil {
		t.Error("IAM accepts a runner's token as a bearer")
	}
	if _, err := verifyIssuedBearer(tctx(), db, access); err == nil {
		t.Error("userinfo accepts a runner's token")
	}
	if _, _, err := PlatformBearer(tctx(), db, access); err == nil {
		t.Error("a runner's token passes as a platform application's bearer")
	}
	status, _ := userinfo(t, app, access)
	if status != 401 {
		t.Errorf("userinfo answered a runner's token %d, want 401", status)
	}
	// The same subject's token without the marker is a bearer: the marker is what refuses.
	sa := sas[0]
	if _, err := VerifyToken(tctx(), db, bearerOf(t, db, runnerApp, sa, nil)); err != nil {
		t.Errorf("control: the account's ordinary token is refused: %v", err)
	}

	// The Platform flag the Factory's own application carries does not make the token a
	// platform application's: the marker refuses it there as it does everywhere.
	runnerApp.Platform = true
	if err := runnerApp.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PlatformBearer(tctx(), db, access); err == nil {
		t.Error("a runner's token passes as a bearer of a Platform application")
	}

	// Nor does a client allowed to exchange tokens trade it for a bearer: the exchange
	// takes the account's ordinary token (the control) and not the runner's.
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "hanzo-console")
	seedApp(t, db, appOpts{clientID: "hanzo-console", secret: "top-secret"})
	traded := func(subject string) (int, map[string]any) {
		return exchange(t, app, "hanzo-console", "top-secret", url.Values{"subject_token": {subject}, "resource": {"hanzo-console"}})
	}
	if status, out := traded(bearerOf(t, db, runnerApp, sa, nil)); status != 200 {
		t.Errorf("control: the account's ordinary token is not exchanged: %d %v", status, out)
	}
	if status, out := traded(access); status != 400 || out["error"] != "invalid_grant" || out["access_token"] != nil {
		t.Errorf("a runner's token was exchanged: %d %v", status, out)
	}

	// The audit rows: the mint as service-account create writes it, the exchange under
	// the org with the registration it was for.
	rows := auditRows(t, db, schema.ActionServiceAccountCreate)
	if len(rows) != 1 || rows[0].Owner != "acme" || rows[0].User != "acme/alice" || rows[0].Object != "acme-runner" || rows[0].Response != regID {
		t.Fatalf("audit rows = %+v", rows)
	}
	rows = auditRows(t, db, schema.ActionRunnerToken)
	if len(rows) != 1 || rows[0].Owner != "acme" || rows[0].User != "acme/acme-runner" || rows[0].Object != "acme-runner" || rows[0].Response != regID {
		t.Fatalf("exchange audit rows = %+v", rows)
	}
	if !schema.PlatformWritten(schema.ActionRunnerToken) {
		t.Error("no request may file a runner-token record")
	}
}

// Only the administrator of a tenant organization mints, for that organization, with
// their own sign-in; every refusal writes nothing.
func TestRunnerMint_RefusesWhoMayNot(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	seedApprover(t, db, "acme", "alice", testAgentHint, true, true)
	seedApprover(t, db, "acme", "bob", "bob@acme.test", false, true)
	seedApprover(t, db, "acme", "zed", "zed@acme.test", true, true)
	seedApprover(t, db, "orgb", "carol", "carol@orgb.test", true, true)
	seedApprover(t, db, "admin", "root", "root@hanzo.test", true, true)
	seedApprover(t, db, "hanzo", "dave", "dave@hanzo.test", true, true)
	seedApprover(t, db, "hanzo-id", "erin", "erin@hanzo.test", true, true)
	grantRole(t, db, "acme/alice", "acme", store.RoleOwner)
	grantRole(t, db, "acme/zed", "acme", store.RoleAdmin) // an administrator, and not the owner
	grantRole(t, db, "orgb/carol", "orgb", store.RoleOwner)
	grantRole(t, db, "hanzo/dave", "hanzo", store.RoleOwner)
	grantRole(t, db, "hanzo-id/erin", "hanzo-id", store.RoleOwner) // a directory is no one's tenant
	load := func(owner, name string) *schema.User {
		u, err := store.GetUserByName(tctx(), db, owner, name)
		if err != nil || u == nil {
			t.Fatalf("load %s/%s: %v", owner, name, err)
		}
		return u
	}
	alice := bearerOf(t, db, runnerApp, load("acme", "alice"), nil)

	// A machine: the account of an earlier mint.
	if resp, m := mintRunner(t, app, alice, `{"organization":"acme"}`); resp.StatusCode != 200 {
		t.Fatalf("mint: %d %v", resp.StatusCode, m)
	}
	machine := bearerOf(t, db, runnerApp, load("acme", "acme-runner"), nil)
	before := len(auditRows(t, db, schema.ActionServiceAccountCreate)) + len(auditRows(t, db, schema.ActionServiceAccountUpdate))

	cases := []struct {
		name, bearer, body string
		status             int
	}{
		{"no bearer", "", `{"organization":"acme"}`, 401},
		{"a bearer that is not IAM's", "not.a.jwt", `{"organization":"acme"}`, 401},
		{"a member", bearerOf(t, db, runnerApp, load("acme", "bob"), nil), `{"organization":"acme"}`, 403},
		{"an administrator who is not the owner", bearerOf(t, db, runnerApp, load("acme", "zed"), nil), `{"organization":"acme"}`, 403},
		{"another org's administrator", bearerOf(t, db, runnerApp, load("orgb", "carol"), nil), `{"organization":"acme"}`, 403},
		{"a machine", machine, `{"organization":"acme"}`, 403},
		{"a token minted for the administrator by another", bearerOf(t, db, runnerApp, load("acme", "alice"), func(id *Identity) { id.Act = &Actor{Sub: "acme/x"} }), `{"organization":"acme"}`, 403},
		{"an impersonation no operator stands behind", bearerOf(t, db, runnerApp, load("acme", "alice"), func(id *Identity) { id.Imp = true }), `{"organization":"acme"}`, 401},
		{"the admin org, by its SuperAdmin", bearerOf(t, db, runnerApp, load("admin", "root"), nil), `{"organization":"admin"}`, 403},
		{"a tenant, by a SuperAdmin", bearerOf(t, db, runnerApp, load("admin", "root"), nil), `{"organization":"orgb"}`, 403},
		{"a platform org, by another org's administrator", alice, `{"organization":"hanzo"}`, 403},
		{"a directory org, by its own owner", bearerOf(t, db, runnerApp, load("hanzo-id", "erin"), nil), `{"organization":"hanzo-id"}`, 403},
		{"the admin org, by an administrator", alice, `{"organization":"admin"}`, 403},
		{"a reserved org", alice, `{"organization":"built-in"}`, 403},
		{"no body", alice, ``, 400},
		{"not an org name", alice, `{"organization":"Acme Corp"}`, 400},
		{"no organization", alice, `{}`, 400},
	}
	for _, c := range cases {
		resp, m := mintRunner(t, app, c.bearer, c.body)
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d %v, want %d", c.name, resp.StatusCode, m, c.status)
		}
		if _, ok := m["credential"]; ok {
			t.Errorf("%s: minted", c.name)
		}
	}
	if n := len(auditRows(t, db, schema.ActionServiceAccountCreate)) + len(auditRows(t, db, schema.ActionServiceAccountUpdate)); n != before {
		t.Errorf("refusals wrote %d audit rows", n-before)
	}
	for _, org := range []string{"admin", "built-in", "orgb", "hanzo-id"} {
		if n := len(agentAccounts(t, db, org)); n != 0 {
			t.Errorf("%s holds %d service accounts", org, n)
		}
	}
	if len(runnerAccounts(t, db)) != 1 {
		t.Errorf("acme holds %d service accounts, want the one the first mint filed", len(runnerAccounts(t, db)))
	}

	// Each tenant's own administrator mints for it.
	if resp, m := mintRunner(t, app, bearerOf(t, db, runnerApp, load("orgb", "carol"), nil), `{"organization":"orgb"}`); resp.StatusCode != 200 {
		t.Errorf("an administrator minting for their own tenant: %d %v", resp.StatusCode, m)
	}
}

// An org the platform runs under its own name holds a runner too, minted by its own
// administrator and nobody else, and the token it yields is a program to every reader
// of authz: the org's role in `orgs`, no org administrator.
func TestRunnerMint_APlatformOrgsRunnerIsAMachine(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	seedApprover(t, db, "hanzo", "dave", "dave@hanzo.test", true, true)
	seedApprover(t, db, "hanzo", "dora", "dora@hanzo.test", false, true)
	seedApprover(t, db, "hanzo", "dina", "dina@hanzo.test", true, true)
	seedApprover(t, db, "acme", "alice", testAgentHint, true, true)
	grantRole(t, db, "hanzo/dave", "hanzo", store.RoleOwner)
	grantRole(t, db, "hanzo/dina", "hanzo", store.RoleAdmin)
	grantRole(t, db, "acme/alice", "acme", store.RoleOwner)
	load := func(owner, name string) *schema.User {
		u, err := store.GetUserByName(tctx(), db, owner, name)
		if err != nil || u == nil {
			t.Fatalf("load %s/%s: %v", owner, name, err)
		}
		return u
	}
	for name, who := range map[string]*schema.User{"another org's owner": load("acme", "alice"), "its own member": load("hanzo", "dora"), "its own administrator, not its owner": load("hanzo", "dina")} {
		if resp, m := mintRunner(t, app, bearerOf(t, db, runnerApp, who, nil), `{"organization":"hanzo"}`); resp.StatusCode != 403 || m["credential"] != nil {
			t.Errorf("%s minting for hanzo: %d %v", name, resp.StatusCode, m)
		}
	}

	resp, minted := mintRunner(t, app, bearerOf(t, db, runnerApp, load("hanzo", "dave"), nil), `{"organization":"hanzo"}`)
	if sub, _ := minted["subject"].(string); resp.StatusCode != 200 || !factorySubject.MatchString(sub) {
		t.Fatalf("hanzo's own owner minting for hanzo: %d %v", resp.StatusCode, minted)
	}
	resp, tok := exchangeRunner(t, app, minted["credential"].(string))
	if resp.StatusCode != 200 || tok["scope"] != "runner" {
		t.Fatalf("exchange: %d %v", resp.StatusCode, tok)
	}
	p := payloadOf(t, tok["access_token"].(string))
	if p["sub"] != minted["subject"] {
		t.Errorf("sub = %v, want the mint's subject %v", p["sub"], minted["subject"])
	}
	orgs, _ := p["orgs"].([]any)
	if o, _ := orgs[0].(map[string]any); len(orgs) != 1 || o["org"] != "hanzo" || o["role"] != "admin" ||
		p["owner"] != "hanzo" || p["billing_account"] != account.Org("hanzo").String() {
		t.Errorf("owner/orgs/billing_account = %v/%v/%v", p["owner"], p["orgs"], p["billing_account"])
	}
	if mark, _ := p["hanzo_runner"].(map[string]any); mark["for"] != "hanzo" || mark["kind"] != "org" || mark["id"] != minted["id"] {
		t.Errorf("hanzo_runner = %v", p["hanzo_runner"])
	}

	// A reader of authz takes it for a program that holds the org's role: the org opens
	// for it, and nobody administers it.
	var read policy.Claims
	raw, _ := json.Marshal(p)
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}
	if !read.Machine() || read.OrgAdmin("hanzo") || read.Sudo() || read.Home() != "hanzo" || read.Default() != "hanzo" {
		t.Errorf("authz reads a platform org's runner as machine=%v orgAdmin=%v sudo=%v home=%q default=%q",
			read.Machine(), read.OrgAdmin("hanzo"), read.Sudo(), read.Home(), read.Default())
	}
	// Its marker keeps it out of IAM as for any runner.
	if _, err := VerifyToken(tctx(), db, tok["access_token"].(string)); err == nil {
		t.Error("IAM accepts a platform org's runner token as a bearer")
	}
}

// With no application configured, or one that does not issue them, nothing is minted
// and no account is filed.
func TestRunnerMint_FailsClosedWithoutItsApplication(t *testing.T) {
	app, db := newServer(t)
	seedApprover(t, db, "acme", "alice", testAgentHint, true, true)
	grantRole(t, db, "acme/alice", "acme", store.RoleOwner)
	alice, _ := store.GetUserByName(tctx(), db, "acme", "alice")
	issuer := seedApp(t, db, appOpts{clientID: testRunnerClient})
	bearer := bearerOf(t, db, issuer, alice, nil)

	refused := func(why string) {
		t.Helper()
		resp, m := mintRunner(t, app, bearer, `{"organization":"acme"}`)
		if resp.StatusCode != 503 || m["credential"] != nil {
			t.Errorf("%s: %d %v, want 503", why, resp.StatusCode, m)
		}
		if n := len(runnerAccounts(t, db)); n != 0 {
			t.Errorf("%s: %d accounts filed", why, n)
		}
	}
	refused("default hanzo-git does not declare jwt-bearer")

	t.Setenv(envRunnerClient, testRunnerClient)
	refused("explicit client does not declare jwt-bearer")

	app2, db2 := newServer(t)
	t.Setenv(envRunnerClient, "no-such-client")
	seedApprover(t, db2, "acme", "alice", testAgentHint, true, true)
	grantRole(t, db2, "acme/alice", "acme", store.RoleOwner)
	a2, _ := store.GetUserByName(tctx(), db2, "acme", "alice")
	other := seedApp(t, db2, appOpts{clientID: testRunnerClient, grants: []string{grantTypeAssertion}})
	if resp, m := mintRunner(t, app2, bearerOf(t, db2, other, a2, nil), `{"organization":"acme"}`); resp.StatusCode != 503 {
		t.Errorf("an unknown client: %d %v", resp.StatusCode, m)
	}

	// Zero-env default: with IAM_RUNNER_CLIENT unset and hanzo-git declaring jwt-bearer,
	// minting and exchanging succeed out of the box without any env var.
	t.Setenv(envRunnerClient, "")
	resp, m := mintRunner(t, app2, bearerOf(t, db2, other, a2, nil), `{"organization":"acme"}`)
	if resp.StatusCode != 200 || m["credential"] == nil {
		t.Fatalf("zero-env default hanzo-git mint: %d %v, want 200", resp.StatusCode, m)
	}
	if resp, tok := exchangeRunner(t, app2, m["credential"].(string)); resp.StatusCode != 200 || tok["access_token"] == nil {
		t.Fatalf("zero-env default hanzo-git exchange: %d %v, want 200", resp.StatusCode, tok)
	}
}

// Minting again replaces the credential: the earlier exchanges for nothing, and the
// organization still holds one account and one registration.
func TestRunnerMint_AMintReplacesTheLast(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	first := runnerOf(t, app, db, runnerApp)
	if resp, m := exchangeRunner(t, app, first["credential"].(string)); resp.StatusCode != 200 {
		t.Fatalf("the first credential: %d %v", resp.StatusCode, m)
	}

	alice, _ := store.GetUserByName(tctx(), db, "acme", "alice")
	resp, second := mintRunner(t, app, bearerOf(t, db, runnerApp, alice, nil), `{"organization":"acme"}`)
	if resp.StatusCode != 200 || second["id"] == first["id"] || second["subject"] != first["subject"] {
		t.Fatalf("second mint: %d %v", resp.StatusCode, second)
	}

	resp, m := exchangeRunner(t, app, first["credential"].(string))
	if resp.StatusCode != 400 || m["error"] != "invalid_grant" || m["access_token"] != nil {
		t.Errorf("the replaced credential: %d %v, want 400 invalid_grant", resp.StatusCode, m)
	}
	resp, m = exchangeRunner(t, app, second["credential"].(string))
	if resp.StatusCode != 200 {
		t.Fatalf("the new credential: %d %v", resp.StatusCode, m)
	}
	if mark := payloadOf(t, m["access_token"].(string))["hanzo_runner"].(map[string]any); mark["id"] != second["id"] {
		t.Errorf("the token's credential id = %v, want %v", mark["id"], second["id"])
	}

	if sas := runnerAccounts(t, db); len(sas) != 1 || sas[0].Tag != second["id"] {
		t.Errorf("accounts = %+v", sas)
	}
	rows, err := orm.TypedQuery[schema.Token](db).Filter("User=", "acme/acme-runner").Filter("UserCode>", "").GetAll(tctx())
	if err != nil || len(rows) != 1 || registrationOf(rows[0]) != second["id"] {
		t.Errorf("registration rows = %v (%v), want only the second", rows, err)
	}
	if rows := auditRows(t, db, schema.ActionServiceAccountUpdate); len(rows) != 1 || rows[0].Response != second["id"] {
		t.Errorf("the re-mint's audit rows = %+v", rows)
	}
}

// Deleting the account ends the credential, and an account made over its name is not
// the one the credential was filed for.
func TestRunnerExchange_EndsWithTheAccountAndWhenNotGenuine(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	clock := pinClock(t)
	minted := runnerOf(t, app, db, runnerApp)
	credential := minted["credential"].(string)

	refused := func(name, a string) {
		t.Helper()
		resp, m := exchangeRunner(t, app, a)
		if resp.StatusCode != 400 || m["error"] != "invalid_grant" || m["access_token"] != nil {
			t.Errorf("%s: %d %v, want 400 invalid_grant", name, resp.StatusCode, m)
		}
	}
	ghost, _, err := agentAssertionFor(tctx(), db, runnerApp, agentRegPrefix+strings.Repeat("a", 26), "https://hanzo.id", *clock)
	if err != nil {
		t.Fatal(err)
	}
	refused("an unknown registration", ghost)
	saved := *clock
	*clock = clock.Add(agentAssertionTTL + time.Second)
	refused("an expired credential", credential)
	*clock = saved

	sa := runnerAccounts(t, db)[0]
	if _, err := store.ForgetUser(tctx(), db, sa.Owner+"/"+sa.Name); err != nil {
		t.Fatal(err)
	}
	if err := sa.DeleteCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	refused("a deleted account", credential)
	seedApprover(t, db, sa.Owner, sa.Name, "", false, false)
	refused("a different account of the same name", credential)
	if rows := auditRows(t, db, schema.ActionRunnerToken); len(rows) != 0 {
		t.Errorf("refused exchanges wrote %d audit rows", len(rows))
	}
}

// An assertion is exchanged through the application it names and no other, and an
// agent's behaves as it did: its token is an agent's, with no marker and no role of
// the runner's, whichever other application is configured.
func TestRunnerExchange_AnAgentStaysAnAgent(t *testing.T) {
	app, db := newServer(t)
	agentApp := offerAgents(t, db)
	runnerApp := offerRunners(t, db)
	clock := pinClock(t)
	_, claimed := claimedAgent(t, app, db)
	minted := runnerOf(t, app, db, runnerApp)

	// The agent's exchange: its application, its scope, the account's own type, no marker.
	resp, m := exchangeAssertion(t, app, claimed["identity_assertion"].(string))
	if resp.StatusCode != 200 || m["scope"] != "openid" || m["expires_in"] != float64(3600) {
		t.Fatalf("the agent's exchange: %d %v", resp.StatusCode, m)
	}
	p := payloadOf(t, m["access_token"].(string))
	if _, ok := p["hanzo_runner"]; ok || p["azp"] != testAgentClient || p["type"] != schema.Program || p["scope"] != "openid" {
		t.Errorf("the agent's token = %v", p)
	}
	// Its subject is still the account's natural key: only a runner's is a UUID.
	for _, sa := range runnerAccounts(t, db) {
		if strings.Contains(sa.Name, "-agent-") && p["sub"] != sa.Owner+"/"+sa.Name {
			t.Errorf("the agent's sub = %v, want %s/%s", p["sub"], sa.Owner, sa.Name)
		}
	}
	if _, err := VerifyToken(tctx(), db, m["access_token"].(string)); err != nil {
		t.Errorf("the agent's token is no bearer: %v", err)
	}

	// No other mint writes the marker: neither the claim, nor the refresh of either path.
	for _, tok := range []string{claimed["access_token"].(string), bearerOf(t, db, agentApp, runnerAccounts(t, db)[0], nil)} {
		if _, ok := payloadOf(t, tok)["hanzo_runner"]; ok {
			t.Error("a token that is not a runner's carries hanzo_runner")
		}
	}

	// An agent's registration through the runner application, and a runner's through the
	// agent's, exchange for nothing: the row names the application it was filed for.
	var agentReg string
	for _, sa := range runnerAccounts(t, db) {
		if strings.Contains(sa.Name, "-agent-") {
			agentReg = sa.Tag
		}
	}
	crossed, _, err := agentAssertionFor(tctx(), db, runnerApp, agentReg, "https://hanzo.id", *clock)
	if err != nil {
		t.Fatal(err)
	}
	crossedBack, _, err := agentAssertionFor(tctx(), db, agentApp, minted["id"].(string), "https://hanzo.id", *clock)
	if err != nil {
		t.Fatal(err)
	}
	// And a genuine assertion naming an application that is neither.
	stranger := seedApp(t, db, appOpts{clientID: "hanzo-other", grants: []string{agentClaimGrant, grantTypeAssertion}})
	third, _, err := agentAssertionFor(tctx(), db, stranger, minted["id"].(string), "https://hanzo.id", *clock)
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]string{"an agent's registration as a runner's": crossed, "a runner's as an agent's": crossedBack, "a third application's": third} {
		resp, m := exchangeRunner(t, app, a)
		if resp.StatusCode != 400 || m["error"] != "invalid_grant" || m["access_token"] != nil {
			t.Errorf("%s: %d %v, want 400 invalid_grant", name, resp.StatusCode, m)
		}
	}
}

// One application named for both, which the deployment should not do, issues no runner
// credential and leaves agents as they were: an agent's exchange is never taken for a
// runner's.
func TestRunnerExchange_OneApplicationForBothIsNoRunner(t *testing.T) {
	app, db := newServer(t)
	t.Setenv(envAgentSkills, `{"hanzo.id":"`+testAgentSkill+`"}`)
	t.Setenv(envAgentClient, testRunnerClient)
	t.Setenv(envRunnerClient, testRunnerClient)
	resetDeviceBudgets()
	t.Cleanup(resetDeviceBudgets)
	shared := seedApp(t, db, appOpts{clientID: testRunnerClient, grants: []string{agentClaimGrant, grantTypeAssertion}})
	pinClock(t)
	_, claimed := claimedAgent(t, app, db)

	resp, m := exchangeAssertion(t, app, claimed["identity_assertion"].(string))
	if resp.StatusCode != 200 || m["scope"] != "openid" {
		t.Fatalf("the agent's exchange: %d %v", resp.StatusCode, m)
	}
	if _, ok := payloadOf(t, m["access_token"].(string))["hanzo_runner"]; ok {
		t.Error("an agent's token carries hanzo_runner")
	}
	grantRole(t, db, testAgentOrg+"/alice", testAgentOrg, store.RoleOwner)
	alice, _ := store.GetUserByName(tctx(), db, testAgentOrg, "alice")
	if resp, m := mintRunner(t, app, bearerOf(t, db, shared, alice, nil), `{"organization":"acme"}`); resp.StatusCode != 503 || m["credential"] != nil {
		t.Errorf("a runner credential from the agent application: %d %v", resp.StatusCode, m)
	}
}

// The role the Factory reads is never minted for a reserved org's account.
func TestRunnerAccount_IsATenantsRunnerOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		sa   schema.User
		want bool
	}{
		"acme's runner":         {schema.User{Owner: "acme", Name: "acme-runner"}, true},
		"an agent of acme":      {schema.User{Owner: "acme", Name: "acme-agent-abcdefgh"}, false},
		"another org's runner":  {schema.User{Owner: "acme", Name: "orgb-runner"}, false},
		"the admin org's":       {schema.User{Owner: "admin", Name: "admin-runner"}, false},
		"a built-in org's":      {schema.User{Owner: "built-in", Name: "built-in-runner"}, false},
		"a platform org's":      {schema.User{Owner: "hanzo", Name: "hanzo-runner"}, true},
		"a directory org's":     {schema.User{Owner: "hanzo-id", Name: "hanzo-id-runner"}, false},
		"a person named runner": {schema.User{Owner: "acme", Name: "runner"}, false},
	} {
		if got := isRunnerAccount(&tc.sa); got != tc.want {
			t.Errorf("%s: isRunnerAccount = %v, want %v", name, got, tc.want)
		}
	}
}

// Whoever holds the owner role in a tenant by an org-wide membership mints for it, wherever
// their own account lives: most tenants are held from a brand's directory. An administrator
// who is not its owner does not, nor does a plain member, nor a grant scoped to a workspace,
// nor a SuperAdmin who holds a membership there.
func TestRunnerMint_ByMembershipOfTheOrg(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	seedApprover(t, db, "hanzo-id", "erin", "erin@hanzo.test", false, true)
	seedApprover(t, db, "hanzo-id", "owen", "owen@hanzo.test", false, true)
	seedApprover(t, db, "hanzo-id", "frank", "frank@hanzo.test", true, true) // the directory's own administrator
	seedApprover(t, db, "hanzo-id", "gina", "gina@hanzo.test", false, true)
	seedApprover(t, db, "hanzo-id", "hugo", "hugo@hanzo.test", false, true)
	seedApprover(t, db, "hanzo-id", "ruth", "ruth@hanzo.test", false, true)
	seedApprover(t, db, "admin", "root", "root@hanzo.test", true, true)
	load := func(owner, name string) *schema.User {
		u, err := store.GetUserByName(tctx(), db, owner, name)
		if err != nil || u == nil {
			t.Fatalf("load %s/%s: %v", owner, name, err)
		}
		return u
	}
	grant := func(user, org, workspace, role string) {
		t.Helper()
		if _, err := store.EnsureMembershipIn(tctx(), db, user, org, workspace, "", role); err != nil {
			t.Fatal(err)
		}
	}
	grant("hanzo-id/erin", "acme", "", store.RoleAdmin)
	grant("hanzo-id/owen", "acme", "", store.RoleOwner)
	grant("hanzo-id/ruth", "acme", "", store.RoleOwner)
	grant("hanzo-id/ruth", "acme", "ws1", store.RoleMember)
	grant("hanzo-id/gina", "acme", "", store.RoleMember)
	grant("hanzo-id/hugo", "acme", "ws1", store.RoleAdmin)
	grant("admin/root", "acme", "", store.RoleOwner)
	mint := func(owner, name, org string) (*http.Response, map[string]any) {
		return mintRunner(t, app, bearerOf(t, db, runnerApp, load(owner, name), nil), `{"organization":"`+org+`"}`)
	}

	// An owner by membership mints wherever their account lives; ruth's narrower grant in a
	// workspace beside her org-wide one changes nothing.
	for _, who := range []string{"owen", "ruth"} {
		resp, m := mint("hanzo-id", who, "acme")
		if sub, _ := m["subject"].(string); resp.StatusCode != 200 || !factorySubject.MatchString(sub) || m["credential"] == nil {
			t.Errorf("%s, a directory account owning acme by membership: %d %v", who, resp.StatusCode, m)
		}
	}
	// The mint is filed under the org and the owner who made it, and the registration names
	// the owner who filed it last.
	for _, row := range auditRows(t, db, schema.ActionServiceAccountCreate) {
		if row.Owner != "acme" || row.User != "hanzo-id/owen" {
			t.Errorf("audit row = %+v", row)
		}
	}
	if rows, err := orm.TypedQuery[schema.Token](db).Filter("User=", "acme/acme-runner").Filter("UserCode>", "").GetAll(tctx()); err != nil || len(rows) != 1 || rows[0].Minter != "hanzo-id/ruth" {
		t.Errorf("registration rows = %+v (%v), want one filed by hanzo-id/ruth", rows, err)
	}

	for name, c := range map[string]struct{ owner, user, org string }{
		"an administrator by membership, not the owner": {"hanzo-id", "erin", "acme"},
		"a plain member of the org":                     {"hanzo-id", "gina", "acme"},
		"an administrator of one workspace only":        {"hanzo-id", "hugo", "acme"},
		"the directory's administrator, no membership":  {"hanzo-id", "frank", "acme"},
		"an owner of acme, minting for orgb":            {"hanzo-id", "owen", "orgb"},
		"a SuperAdmin holding an owner membership":      {"admin", "root", "acme"},
	} {
		if resp, m := mint(c.owner, c.user, c.org); resp.StatusCode != 403 || m["credential"] != nil {
			t.Errorf("%s: %d %v, want 403", name, resp.StatusCode, m)
		}
	}
	if n := len(agentAccounts(t, db, "orgb")); n != 0 {
		t.Errorf("orgb holds %d service accounts", n)
	}
	if n := len(runnerAccounts(t, db)); n != 1 {
		t.Errorf("acme holds %d service accounts, want the one its administrators share", n)
	}
}

// A runner's subject is its account's own UUID, from the mint on: stable across a mint again,
// and given to an account filed under its natural key before there was one, by the mint and
// by the exchange alike.
func TestRunnerSubject_IsTheAccountsUUID(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	first := runnerOf(t, app, db, runnerApp)
	subject, _ := first["subject"].(string)
	if !factorySubject.MatchString(subject) {
		t.Fatalf("mint answered %v", first)
	}

	exchanged := func(credential string) string {
		t.Helper()
		resp, m := exchangeRunner(t, app, credential)
		if resp.StatusCode != 200 {
			t.Fatalf("exchange: %d %v", resp.StatusCode, m)
		}
		sub, _ := payloadOf(t, m["access_token"].(string))["sub"].(string)
		return sub
	}
	if sub := exchanged(first["credential"].(string)); sub != subject {
		t.Errorf("sub = %q, want the mint's %q", sub, subject)
	}

	// An account filed before: the natural key as its id.
	refile := func() {
		t.Helper()
		if _, err := updateUser(tctx(), db, "acme", "acme-runner", func(_ orm.DB, u *schema.User) error {
			u.Id = "acme/acme-runner"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	idOf := func() string {
		sa, err := store.GetUserByName(tctx(), db, "acme", "acme-runner")
		if err != nil || sa == nil {
			t.Fatalf("load the runner account: %v", err)
		}
		return sa.Id
	}
	refile()
	sub := exchanged(first["credential"].(string))
	if !factorySubject.MatchString(sub) || idOf() != sub {
		t.Errorf("the exchange gave sub %q to an account filed under %q", sub, idOf())
	}
	if again := exchanged(first["credential"].(string)); again != sub {
		t.Errorf("the second exchange said %q, the first %q", again, sub)
	}

	refile()
	alice, _ := store.GetUserByName(tctx(), db, "acme", "alice")
	resp, second := mintRunner(t, app, bearerOf(t, db, runnerApp, alice, nil), `{"organization":"acme"}`)
	got, _ := second["subject"].(string)
	if resp.StatusCode != 200 || !factorySubject.MatchString(got) || idOf() != got {
		t.Fatalf("a mint over an account filed under its natural key: %d %v (id %q)", resp.StatusCode, second, idOf())
	}
	// And the subject resolves to the account through the one decoder every verifier uses.
	if u, err := store.GetUserBySubject(tctx(), db, got); err != nil || u == nil || u.Name != "acme-runner" {
		t.Errorf("the subject %q resolves to %v (%v)", got, u, err)
	}
	if sub := exchanged(second["credential"].(string)); sub != got {
		t.Errorf("sub = %q, want %q", sub, got)
	}
}

// The credential is its minter's word, asked again at every exchange: one who is no longer
// the org's owner (demoted, removed, banned) takes it with them, and the refusal is audited
// against the minter. A later mint by another owner stands on its own minter.
func TestRunnerExchange_EndsWhenTheMinterNoLongerOwns(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	minted := runnerOf(t, app, db, runnerApp)
	credential := minted["credential"].(string)
	regID := minted["id"].(string)

	row, err := orm.Get[schema.Token](db, runnerApp.Owner+"/"+agentRowPrefix+regID)
	if err != nil || row.Minter != "acme/alice" {
		t.Fatalf("the registration row names minter %q (%v), want acme/alice", row.Minter, err)
	}
	if resp, m := exchangeRunner(t, app, credential); resp.StatusCode != 200 {
		t.Fatalf("control: the owner's credential: %d %v", resp.StatusCode, m)
	}

	refused := func(why string) {
		t.Helper()
		resp, m := exchangeRunner(t, app, credential)
		if resp.StatusCode != 400 || m["error"] != "invalid_grant" || m["access_token"] != nil {
			t.Errorf("%s: %d %v, want 400 invalid_grant", why, resp.StatusCode, m)
		}
	}
	setRole := func(user, org, role string) {
		t.Helper()
		m, err := store.MembershipIn(tctx(), db, user, org, "", "")
		if err != nil || m == nil {
			t.Fatalf("membership %s in %s: %v", user, org, err)
		}
		m.Role = role
		if err := m.UpdateCtx(tctx()); err != nil {
			t.Fatal(err)
		}
	}
	setAccount := func(change func(*schema.User)) {
		t.Helper()
		if _, err := updateUser(tctx(), db, "acme", "alice", func(_ orm.DB, u *schema.User) error {
			change(u)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	setRole("acme/alice", "acme", store.RoleAdmin)
	refused("a minter demoted to administrator")
	setRole("acme/alice", "acme", store.RoleOwner)
	if resp, m := exchangeRunner(t, app, credential); resp.StatusCode != 200 {
		t.Errorf("the owner again: %d %v", resp.StatusCode, m)
	}

	setRole("acme/alice", "acme", store.RoleMember)
	refused("a minter demoted to member")
	setRole("acme/alice", "acme", store.RoleOwner)

	setAccount(func(u *schema.User) { u.IsForbidden = true })
	refused("a minter who is banned")
	setAccount(func(u *schema.User) { u.IsForbidden, u.IsDeleted = false, true })
	refused("a minter who is deleted")
	setAccount(func(u *schema.User) { u.IsDeleted = false })
	if resp, m := exchangeRunner(t, app, credential); resp.StatusCode != 200 {
		t.Errorf("control: the minter in good standing again: %d %v", resp.StatusCode, m)
	}

	// A registration filed before the minter was recorded names none and is minted again.
	row.Minter = ""
	if err := store.SaveToken(tctx(), db, row); err != nil {
		t.Fatal(err)
	}
	refused("a registration that names no minter")

	// Every refusal is audited under the org, against the minter whose ownership lapsed
	// (the account itself, when the registration names none), with the registration; the
	// exchanges that were served are the 200s.
	served, denied, unnamed := 0, 0, 0
	for _, r := range auditRows(t, db, schema.ActionRunnerToken) {
		switch {
		case r.StatusCode == 200 && r.User == "acme/acme-runner":
			served++
		case r.StatusCode == 403 && r.Owner == "acme" && r.User == "acme/alice" && r.Response == regID && r.Object == "acme-runner":
			denied++
		case r.StatusCode == 403 && r.Owner == "acme" && r.User == "acme/acme-runner" && r.Response == regID && r.Object == "acme-runner":
			unnamed++
		default:
			t.Errorf("audit row = %+v", r)
		}
	}
	if served != 3 || denied != 4 || unnamed != 1 {
		t.Errorf("audit rows: %d served, %d refused against the minter, %d refused with none named; want 3, 4 and 1", served, denied, unnamed)
	}

	// Another owner's mint stands on its own minter: the first minter's loss does not touch it.
	seedApprover(t, db, "acme", "olga", "olga@acme.test", true, true)
	grantRole(t, db, "acme/olga", "acme", store.RoleOwner)
	olga, _ := store.GetUserByName(tctx(), db, "acme", "olga")
	resp, second := mintRunner(t, app, bearerOf(t, db, runnerApp, olga, nil), `{"organization":"acme"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("second owner's mint: %d %v", resp.StatusCode, second)
	}
	setRole("acme/alice", "acme", store.RoleMember)
	if resp, m := exchangeRunner(t, app, second["credential"].(string)); resp.StatusCode != 200 {
		t.Errorf("the credential of an owner who still owns: %d %v", resp.StatusCode, m)
	}
}

func TestRunnerMint_BodyOnlyAfterAuthentication(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	seedApprover(t, db, "acme", "alice", testAgentHint, true, true)
	grantRole(t, db, "acme/alice", "acme", store.RoleOwner)
	alice, err := store.GetUserByName(tctx(), db, "acme", "alice")
	if err != nil || alice == nil {
		t.Fatal("missing synthetic user")
	}
	token := bearerOf(t, db, runnerApp, alice, nil)
	for _, tc := range []struct {
		bearer, body string
		status       int
	}{
		{"", "{", 401},
		{token, "{", 400},
		{token, "{}", 400},
		{token, `{"organization":"acme"}` + strings.Repeat(" ", agentBodyLimit), 400},
	} {
		req := httptest.NewRequest("POST", PathRunnerCredential+"?organization=acme", strings.NewReader(tc.body))
		req.Host = "hanzo.id"
		req.Header.Set("Content-Type", "application/json")
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		resp, raw := do(t, app, req)
		m := decode(t, raw)
		if resp.StatusCode != tc.status || m["error"] == nil || m["credential"] != nil || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Errorf("expected no-store OAuth refusal %d, got %d", tc.status, resp.StatusCode)
		}
	}
	if len(runnerAccounts(t, db)) != 0 {
		t.Error("a refused request created a runner")
	}
}
