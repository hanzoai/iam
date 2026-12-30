// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/account"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential: the host signs one for each CI job, and the runner exchanges it for
// the access token the Factory accepts a runner on. The exchange is driven through the real
// router, as the agent tests are.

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

// holdOrg files an organization, when it is not already there.
func holdOrg(t *testing.T, db orm.DB, name string) {
	t.Helper()
	if held, err := store.GetOrganizationByName(tctx(), db, name); err != nil {
		t.Fatal(err)
	} else if held != nil {
		return
	}
	o := orm.New[schema.Organization](db)
	o.Owner, o.Name = policy.AdminOrg, name
	o.SetId(policy.AdminOrg + "/" + name)
	if err := o.CreateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
}

// jobOf is the credential of one of org's jobs.
func jobOf(t *testing.T, db orm.DB, org string) string {
	t.Helper()
	holdOrg(t, db, org)
	credential, err := RunnerAssertion(tctx(), db, org, "hanzo.id", 3*time.Hour)
	if err != nil {
		t.Fatalf("a credential for %s: %v", org, err)
	}
	return credential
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

// refusedRunner fails unless the credential exchanges for nothing.
func refusedRunner(t *testing.T, app *zip.App, why, credential string) {
	t.Helper()
	resp, m := exchangeRunner(t, app, credential)
	if resp.StatusCode != 400 || m["error"] != "invalid_grant" || m["access_token"] != nil {
		t.Errorf("%s: %d %v, want 400 invalid_grant", why, resp.StatusCode, m)
	}
}

func runnerAccounts(t *testing.T, db orm.DB) []*schema.User {
	return agentAccounts(t, db, testAgentOrg)
}

// The exchange answers the token the Factory reads, with exactly the claims it reads, and
// the account stays a plain member.
func TestRunner_TheExchangeYieldsTheFactorysToken(t *testing.T) {
	app, db := newServer(t)
	runnerApp := offerRunners(t, db)
	pinClock(t)
	credential := jobOf(t, db, "acme")
	regID, _ := payloadOf(t, credential)["sub"].(string)
	if !validRegistrationID(regID) {
		t.Fatalf("the credential's subject is %q", regID)
	}

	// One account, a service account of the org, and not an administrator: the role the
	// Factory reads is the token's word, not the account's.
	sas := runnerAccounts(t, db)
	if len(sas) != 1 || sas[0].Name != "acme-runner" || sas[0].IsAdmin || !sas[0].Machine() || sas[0].PasswordHash != "" {
		t.Fatalf("accounts = %+v", sas)
	}

	// The broker's exchange; the request's scope and resource are not what is signed.
	form := url.Values{
		"grant_type": {grantTypeAssertion}, "assertion": {credential},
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
	if p["iss"] != "https://hanzo.id" || !factorySubject.MatchString(p["sub"].(string)) || p["tokenType"] != "access-token" {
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

	// The sign-in is filed under the org with the credential it was for.
	rows := auditRows(t, db, schema.ActionRunnerToken)
	if len(rows) != 1 || rows[0].Owner != "acme" || rows[0].User != "acme/acme-runner" || rows[0].Object != "acme-runner" || rows[0].Response != regID {
		t.Fatalf("exchange audit rows = %+v", rows)
	}
	if !schema.PlatformWritten(schema.ActionRunnerToken) {
		t.Error("no request may file a runner-token record")
	}
}

// Every tenant is served alike and each job signs in as its own org: jobs side by side hold
// credentials of their own, one org's names no other, and nothing is written down for one.
func TestRunner_EachJobIsItsOrgsAlone(t *testing.T) {
	app, db := newServer(t)
	offerRunners(t, db)
	pinClock(t)
	seen := map[string]bool{}
	for _, org := range []string{"acme", "orgb", "hanzo", "acme"} {
		credential := jobOf(t, db, org)
		resp, m := exchangeRunner(t, app, credential)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %v", org, resp.StatusCode, m)
		}
		p := payloadOf(t, m["access_token"].(string))
		orgs, _ := p["orgs"].([]any)
		o, _ := orgs[0].(map[string]any)
		mark, _ := p["hanzo_runner"].(map[string]any)
		if len(orgs) != 1 || o["org"] != org || p["owner"] != org || mark["for"] != org || p["billing_account"] != account.Org(org).String() {
			t.Errorf("%s's job signs in as %v / %v / %v", org, p["owner"], orgs, mark)
		}
		id, _ := mark["id"].(string)
		if seen[id] {
			t.Errorf("two jobs share the credential id %s", id)
		}
		seen[id] = true
		var read policy.Claims
		raw, _ := json.Marshal(p)
		if err := json.Unmarshal(raw, &read); err != nil {
			t.Fatal(err)
		}
		if !read.Machine() || read.OrgAdmin(org) || read.Sudo() {
			t.Errorf("authz reads %s's runner as machine=%v orgAdmin=%v sudo=%v", org, read.Machine(), read.OrgAdmin(org), read.Sudo())
		}
	}
	if n := len(runnerAccounts(t, db)); n != 1 {
		t.Errorf("acme holds %d accounts after two jobs, want one", n)
	}
	rows, err := orm.TypedQuery[schema.Token](db).Filter("User=", "acme/acme-runner").GetAll(tctx())
	if err != nil || len(rows) != 0 {
		t.Errorf("a credential was written down: %d rows (%v)", len(rows), err)
	}
}

// An org that is no tenant, or is not there, gets no credential and no account; nor does a
// life no job has.
func TestRunner_RefusesWhatIsNoTenantsJob(t *testing.T) {
	_, db := newServer(t)
	offerRunners(t, db)
	for _, org := range []string{"admin", "built-in", "hanzo-id", "", "Acme Corp", "nobody"} {
		if org != "" && org != "Acme Corp" && org != "nobody" {
			holdOrg(t, db, org)
		}
		if credential, err := RunnerAssertion(tctx(), db, org, "hanzo.id", time.Hour); !errors.Is(err, ErrNoRunner) || credential != "" {
			t.Errorf("%q: %q, %v; want ErrNoRunner", org, credential, err)
		}
		if org != "" && len(agentAccounts(t, db, org)) != 0 {
			t.Errorf("%q holds an account", org)
		}
	}
	holdOrg(t, db, "acme")
	for _, life := range []time.Duration{0, -time.Second, runnerMaxLife + time.Second} {
		if credential, err := RunnerAssertion(tctx(), db, "acme", "hanzo.id", life); err == nil || credential != "" {
			t.Errorf("a life of %s was signed", life)
		}
	}
}

// Without the application that issues them, nothing is signed and no account is filed;
// with IAM_RUNNER_CLIENT unset it is hanzo-git.
func TestRunner_FailsClosedWithoutItsApplication(t *testing.T) {
	_, db := newServer(t)
	holdOrg(t, db, "acme")
	seedApp(t, db, appOpts{clientID: testRunnerClient})
	for _, client := range []string{"", testRunnerClient, "no-such-client"} {
		t.Setenv(envRunnerClient, client)
		if credential, err := RunnerAssertion(tctx(), db, "acme", "hanzo.id", time.Hour); err == nil || credential != "" {
			t.Errorf("client %q signed a credential", client)
		}
	}
	if n := len(runnerAccounts(t, db)); n != 0 {
		t.Errorf("%d accounts filed", n)
	}

	app2, db2 := newServer(t)
	t.Setenv(envRunnerClient, "")
	seedApp(t, db2, appOpts{clientID: testRunnerClient, grants: []string{grantTypeAssertion}})
	if resp, m := exchangeRunner(t, app2, jobOf(t, db2, "acme")); resp.StatusCode != 200 || m["access_token"] == nil {
		t.Fatalf("with no variable set: %d %v", resp.StatusCode, m)
	}
}

// A credential ends with its job's life, with its account, when the account is forbidden or
// voids what it was issued, and with its organization. A forbidden account gets no other: that
// is how an organization turns its runners off.
func TestRunner_EndsWithItsJobAccountAndOrg(t *testing.T) {
	app, db := newServer(t)
	offerRunners(t, db)
	clock := pinClock(t)
	credential := jobOf(t, db, "acme")
	if resp, m := exchangeRunner(t, app, credential); resp.StatusCode != 200 {
		t.Fatalf("control: %d %v", resp.StatusCode, m)
	}

	saved := *clock
	*clock = clock.Add(3*time.Hour + assertionLeeway + time.Second)
	refusedRunner(t, app, "past its job's life", credential)
	*clock = saved

	set := func(change func(*schema.User)) {
		t.Helper()
		if _, err := updateUser(tctx(), db, "acme", "acme-runner", func(_ orm.DB, u *schema.User) error {
			change(u)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(func(u *schema.User) { u.IsForbidden = true })
	refusedRunner(t, app, "a forbidden account", credential)
	if c, err := RunnerAssertion(tctx(), db, "acme", "hanzo.id", time.Hour); !errors.Is(err, ErrNoRunner) || c != "" {
		t.Errorf("a forbidden account was given another: %v", err)
	}
	set(func(u *schema.User) { u.IsForbidden, u.Epoch = false, clock.Unix() })
	refusedRunner(t, app, "an account that voided it", credential)
	set(func(u *schema.User) { u.Epoch, u.Type = 0, "" })
	refusedRunner(t, app, "an account that is no service account", credential)
	set(func(u *schema.User) { u.Type = schema.ServiceAccount })
	if resp, m := exchangeRunner(t, app, credential); resp.StatusCode != 200 {
		t.Fatalf("control: the account in good standing: %d %v", resp.StatusCode, m)
	}

	org, err := store.GetOrganizationByName(tctx(), db, "acme")
	if err != nil || org == nil {
		t.Fatal(err)
	}
	sa := runnerAccounts(t, db)[0]
	if _, err := store.ForgetUser(tctx(), db, sa.Owner+"/"+sa.Name); err != nil {
		t.Fatal(err)
	}
	if err := sa.DeleteCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	refusedRunner(t, app, "a deleted account", credential)

	credential = jobOf(t, db, "acme")
	if err := org.DeleteCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	refusedRunner(t, app, "a deleted organization", credential)
}

// Two first jobs of an org at once file one account and both sign in.
func TestRunner_FirstJobsAtOnceShareTheAccount(t *testing.T) {
	app, db := newServer(t)
	offerRunners(t, db)
	holdOrg(t, db, "acme")
	const jobs = 6
	credentials, errs := make([]string, jobs), make([]error, jobs)
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Go(func() { credentials[i], errs[i] = RunnerAssertion(tctx(), db, "acme", "hanzo.id", time.Hour) })
	}
	wg.Wait()
	for i := range jobs {
		if errs[i] != nil {
			t.Fatalf("job %d: %v", i, errs[i])
		}
		if resp, m := exchangeRunner(t, app, credentials[i]); resp.StatusCode != 200 {
			t.Errorf("job %d: %d %v", i, resp.StatusCode, m)
		}
	}
	if n := len(runnerAccounts(t, db)); n != 1 {
		t.Errorf("%d accounts, want one", n)
	}
}

// A runner's subject is its account's own UUID, given once to an account filed under its
// natural key and the same at every sign-in after.
func TestRunner_SubjectIsTheAccountsUUID(t *testing.T) {
	app, db := newServer(t)
	offerRunners(t, db)
	pinClock(t)
	credential := jobOf(t, db, "acme")
	if _, err := updateUser(tctx(), db, "acme", "acme-runner", func(_ orm.DB, u *schema.User) error {
		u.Id = "acme/acme-runner"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	subject := func(credential string) string {
		t.Helper()
		resp, m := exchangeRunner(t, app, credential)
		if resp.StatusCode != 200 {
			t.Fatalf("exchange: %d %v", resp.StatusCode, m)
		}
		sub, _ := payloadOf(t, m["access_token"].(string))["sub"].(string)
		return sub
	}
	first := subject(credential)
	if !factorySubject.MatchString(first) || subject(credential) != first || subject(jobOf(t, db, "acme")) != first {
		t.Errorf("the subject moved from %q", first)
	}
	if u, err := store.GetUserBySubject(tctx(), db, first); err != nil || u == nil || u.Name != "acme-runner" {
		t.Errorf("the subject %q resolves to %v (%v)", first, u, err)
	}
}

// An assertion is exchanged through the application it names and no other: an agent's is
// never a runner's, whatever it is signed through, and an agent's token stays an agent's.
func TestRunner_AnAgentStaysAnAgent(t *testing.T) {
	app, db := newServer(t)
	agentApp := offerAgents(t, db)
	runnerApp := offerRunners(t, db)
	clock := pinClock(t)
	_, claimed := claimedAgent(t, app, db)
	holdOrg(t, db, testAgentOrg)

	resp, m := exchangeAssertion(t, app, claimed["identity_assertion"].(string))
	if resp.StatusCode != 200 || m["scope"] != "openid" || m["expires_in"] != float64(3600) {
		t.Fatalf("the agent's exchange: %d %v", resp.StatusCode, m)
	}
	p := payloadOf(t, m["access_token"].(string))
	if _, ok := p["hanzo_runner"]; ok || p["azp"] != testAgentClient || p["type"] != schema.Program || p["scope"] != "openid" {
		t.Errorf("the agent's token = %v", p)
	}
	if _, err := VerifyToken(tctx(), db, m["access_token"].(string)); err != nil {
		t.Errorf("the agent's token is no bearer: %v", err)
	}

	job := payloadOf(t, jobOf(t, db, testAgentOrg))["sub"].(string)
	var agentReg string
	for _, sa := range runnerAccounts(t, db) {
		if strings.Contains(sa.Name, "-agent-") {
			agentReg = sa.Tag
		}
	}
	stranger := seedApp(t, db, appOpts{clientID: "hanzo-other", grants: []string{agentClaimGrant, grantTypeAssertion}})
	for name, c := range map[string]struct {
		app *schema.Application
		reg string
	}{
		"an agent's registration as a runner's": {runnerApp, agentReg},
		"a job's id as an agent's":              {agentApp, job},
		"a third application's":                 {stranger, job},
	} {
		a, _, err := agentAssertionFor(tctx(), db, c.app, c.reg, "https://hanzo.id", *clock)
		if err != nil {
			t.Fatal(err)
		}
		refusedRunner(t, app, name, a)
	}
}

// One application named for both, which the deployment should not do, issues no runner
// credential and leaves agents as they were.
func TestRunner_OneApplicationForBothIsNoRunner(t *testing.T) {
	app, db := newServer(t)
	t.Setenv(envAgentSkills, `{"hanzo.id":"`+testAgentSkill+`"}`)
	t.Setenv(envAgentClient, testRunnerClient)
	t.Setenv(envRunnerClient, testRunnerClient)
	resetDeviceBudgets()
	t.Cleanup(resetDeviceBudgets)
	seedApp(t, db, appOpts{clientID: testRunnerClient, grants: []string{agentClaimGrant, grantTypeAssertion}})
	pinClock(t)
	_, claimed := claimedAgent(t, app, db)
	resp, m := exchangeAssertion(t, app, claimed["identity_assertion"].(string))
	if resp.StatusCode != 200 || m["scope"] != "openid" {
		t.Fatalf("the agent's exchange: %d %v", resp.StatusCode, m)
	}
	if _, ok := payloadOf(t, m["access_token"].(string))["hanzo_runner"]; ok {
		t.Error("an agent's token carries hanzo_runner")
	}
	holdOrg(t, db, testAgentOrg)
	if c, err := RunnerAssertion(tctx(), db, testAgentOrg, "hanzo.id", time.Hour); err == nil || c != "" {
		t.Error("the agent application signed a runner credential")
	}
}
