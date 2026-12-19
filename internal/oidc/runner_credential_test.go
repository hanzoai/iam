// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential, driven through the real router the way its holders drive it: a
// person asks for one with their own access token, the Factory's runner exchanges it at
// the token endpoint, and the person or their org's administrator ends it.

// runnerRig is the Factory's own application, the platform application a person signs in
// through, and a store the tests seed people into.
type runnerRig struct {
	app     *zip.App
	db      orm.DB
	factory *schema.Application
	cli     *schema.Application
}

// runnerPinSecond pins the clock on a whole second: claims are stated in whole seconds, and
// a test that compares them must not meet the fraction.
func runnerPinSecond(t *testing.T) *time.Time {
	t.Helper()
	clock := pinClock(t)
	*clock = clock.Truncate(time.Second)
	return clock
}

func newRunnerRig(t *testing.T) *runnerRig {
	t.Helper()
	runnerIssues = newBudget(runnerIssueWindow, runnerIssuesPerPerson)
	runnerExchanges = newBudget(runnerExchangeWindow, runnerExchangesPerCredential)
	runnerRefusals = newBudget(time.Hour, runnerRefusalsPerCredential)
	app, db := newServer(t)
	return &runnerRig{
		app: app, db: db,
		factory: seedApp(t, db, appOpts{clientID: "hanzo-git", scopes: []string{"runner"}}),
		cli:     seedApp(t, db, appOpts{clientID: "hanzo-cli"}),
	}
}

// person seeds a person of org, an administrator of it when admin is set, and a member of
// each of orgs at the role named.
func (r *runnerRig) person(t *testing.T, org, name string, admin bool, orgs map[string]string) *schema.User {
	t.Helper()
	seedApprover(t, r.db, org, name, name+"@"+org+".test", admin, true)
	for o, role := range orgs {
		if _, err := store.EnsureMembership(tctx(), r.db, org+"/"+name, o, role); err != nil {
			t.Fatalf("membership %s/%s in %s: %v", org, name, o, err)
		}
	}
	u, err := store.GetUserByName(tctx(), r.db, org, name)
	if err != nil || u == nil {
		t.Fatalf("read %s/%s: %v", org, name, err)
	}
	return u
}

// bearer is the person's own access token, issued through the platform application
// they sign in with.
func (r *runnerRig) bearer(t *testing.T, u *schema.User) string {
	t.Helper()
	return bearerOf(t, r.db, r.cli, u, nil)
}

func (r *runnerRig) issue(t *testing.T, bearer string, body any) (int, map[string]any) {
	t.Helper()
	req := jsonReq("POST", PathCredentials, body)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, raw := do(t, r.app, req)
	return resp.StatusCode, decode(t, raw)
}

func (r *runnerRig) revoke(t *testing.T, bearer, id string) int {
	t.Helper()
	req := formReqNoBody("DELETE", PathCredentials+"/"+id)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, _ := do(t, r.app, req)
	return resp.StatusCode
}

func (r *runnerRig) exchange(t *testing.T, credential string, extra url.Values) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {grantTypeAssertion}, "assertion": {credential}}
	for k, v := range extra {
		form[k] = v
	}
	resp, tok := postToken(t, r.app, form)
	return resp.StatusCode, tok
}

// held issues u a credential and returns its id and the assertion.
func (r *runnerRig) held(t *testing.T, u *schema.User, body map[string]any) (id, credential string) {
	t.Helper()
	status, got := r.issue(t, r.bearer(t, u), body)
	if status != 200 {
		t.Fatalf("issue for %s/%s: %d %v", u.Owner, u.Name, status, got)
	}
	id, _ = got["id"].(string)
	credential, _ = got["credential"].(string)
	if id == "" || credential == "" {
		t.Fatalf("issue answered %v", got)
	}
	return id, credential
}

func (r *runnerRig) claims(t *testing.T, access any) *Claims {
	t.Helper()
	raw, _ := access.(string)
	c, err := verifyToken(tctx(), r.db, raw)
	if err != nil {
		t.Fatalf("the access token does not verify: %v", err)
	}
	return c
}

func (r *runnerRig) audit(t *testing.T, action string) []*schema.AuditLog {
	t.Helper()
	rows, err := orm.TypedQuery[schema.AuditLog](r.db).Filter("Action=", action).GetAll(tctx())
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		t.Fatalf("read the audit trail: %v", err)
	}
	return rows
}

func runnerOrgBody(org string) map[string]any {
	return map[string]any{"for": org, "scope": "runner", "resource": "hanzo-git", "ttl": "720h", "name": "ci"}
}

func runnerOwnBody() map[string]any {
	return map[string]any{"scope": "runner", "resource": "hanzo-git", "ttl": "720h", "name": "laptop"}
}

func runnerWith(body map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for key, val := range body {
		out[key] = val
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func runnerErrorOf(m map[string]any) string {
	s, _ := m["error"].(string)
	return s
}

// An organization's administrator holds a credential for it; exchanging it yields the
// access token the Factory reads: the person, the org alone and first, the scope, the
// Factory's own client, the marker and a short life.
func TestRunnerCredentialOfAnOrg(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)

	status, got := r.issue(t, r.bearer(t, alice), runnerOrgBody("acme"))
	if status != 200 {
		t.Fatalf("issue: %d %v", status, got)
	}
	id, _ := got["id"].(string)
	credential, _ := got["credential"].(string)
	if !validPrefixedID(id, runnerIDPrefix) || strings.Count(credential, ".") != 2 {
		t.Fatalf("id %q, credential %q", id, credential)
	}
	if expires, err := time.Parse(time.RFC3339, got["expires"].(string)); err != nil || !expires.Equal(clock.Add(720*time.Hour).UTC().Truncate(time.Second)) {
		t.Fatalf("expires %v (%v)", got["expires"], err)
	}
	if len(got) != 3 {
		t.Errorf("the answer carries %v, want id, credential and expires", got)
	}

	row, err := store.GetRunnerCredential(tctx(), r.db, id)
	if err != nil || row == nil {
		t.Fatalf("no row for %s: %v", id, err)
	}
	if row.Owner != "admin" || row.Org != "acme" || row.Kind != "org" || row.For != "acme" || row.Subject != "acme/alice" ||
		row.User != "acme/alice" || row.Client != "hanzo-git" || row.Label != "ci" || row.Revoked {
		t.Fatalf("row %+v", row)
	}

	status, tok := r.exchange(t, credential, url.Values{"resource": {"hanzo-git"}, "scope": {"runner"}})
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	if tok["token_type"] != "Bearer" || tok["scope"] != "runner" || tok["expires_in"] != float64(720) {
		t.Fatalf("answer %v", tok)
	}
	c := r.claims(t, tok["access_token"])
	if c.Scope != "runner" || c.Azp != "hanzo-git" || c.Owner != "hanzo" || c.Subject != "acme/alice" || c.Type != "" ||
		c.Act != nil || c.Imp || c.TokenType != "access-token" || c.Issuer != "https://hanzo.id" {
		t.Fatalf("claims %+v", c)
	}
	if len(c.Audience) != 1 || c.Audience[0] != "hanzo-git" {
		t.Fatalf("audience %v", c.Audience)
	}
	if c.Runner == nil || *c.Runner != (RunnerMarker{For: "acme", Kind: "org", ID: id}) {
		t.Fatalf("marker %+v", c.Runner)
	}
	if len(c.Orgs) != 1 || c.Orgs[0] != (schema.OrgRef{Org: "acme", Role: "admin"}) || c.BillingAccount != "org:acme" {
		t.Fatalf("orgs %+v, billing %q", c.Orgs, c.BillingAccount)
	}
	if got := c.ExpiresAt.Time.Sub(*clock); got != runnerAccessTTL {
		t.Fatalf("the access token lives %v, want %v", got, runnerAccessTTL)
	}

	// each act is on the trail, under the org it acts for, and none holds the credential
	for action, n := range map[string]int{schema.ActionRunnerIssue: 1, schema.ActionRunnerExchange: 1, schema.ActionRunnerRevoke: 0} {
		rows := r.audit(t, action)
		if len(rows) != n {
			t.Fatalf("%s: %d rows, want %d", action, len(rows), n)
		}
		for _, row := range rows {
			if row.Organization != "acme" || row.Owner != "acme" || row.User != "acme/alice" || !strings.Contains(row.Object, id) ||
				strings.Contains(row.Object, credential) || strings.Contains(row.Object, tok["access_token"].(string)) {
				t.Errorf("%s: row %+v", action, row)
			}
		}
	}
}

// A person holds a credential for themselves: their own subject, their orgs home first.
func TestRunnerCredentialOfAPerson(t *testing.T) {
	r := newRunnerRig(t)
	bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})

	id, credential := r.held(t, bob, runnerOwnBody())
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	c := r.claims(t, tok["access_token"])
	if c.Runner == nil || *c.Runner != (RunnerMarker{For: "hanzo/bob", Kind: "person", ID: id}) || c.Subject != "hanzo/bob" {
		t.Fatalf("marker %+v, subject %q", c.Runner, c.Subject)
	}
	if len(c.Orgs) != 2 || c.Orgs[0].Org != "hanzo" || c.Orgs[1].Org != "acme" || c.BillingAccount != "" {
		t.Fatalf("orgs %+v, billing %q", c.Orgs, c.BillingAccount)
	}
	// bob also owns acme, and holds its credential beside his own
	r.held(t, bob, runnerOrgBody("acme"))
	if row, _ := store.GetRunnerCredential(tctx(), r.db, id); row == nil || row.Kind != "person" || row.Org != "hanzo" || row.For != "hanzo/bob" {
		t.Fatalf("row %+v", row)
	}
}

// What a person may ask for is the person's own, or an org they own or administer, for
// the Factory's client and the scope `runner`, and nothing else; every refusal is
// answered and none writes a credential.
func TestRunnerCredentialIsRefused(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	carol := r.person(t, "hanzo", "carol", false, map[string]string{"acme": store.RoleMember})
	dave := r.person(t, "lux", "dave", false, nil)
	z := r.person(t, "admin", "z", true, map[string]string{"acme": store.RoleOwner})
	if !z.SuperAdmin() {
		t.Fatal("premise: admin/z is a SuperAdmin")
	}
	longName := strings.Repeat("n", runnerLabelMax+1)

	for name, tc := range map[string]struct {
		bearer string
		body   any
		status int
		code   string
	}{
		"no bearer":                     {"", runnerOrgBody("acme"), 401, "invalid_token"},
		"a garbage bearer":              {"x.y.z", runnerOrgBody("acme"), 401, "invalid_token"},
		"another scope":                 {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", "read:repository"), 400, "invalid_scope"},
		"runner beside another":         {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", "openid runner"), 400, "invalid_scope"},
		"no scope":                      {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", nil), 400, "invalid_scope"},
		"no resource":                   {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", nil), 400, "invalid_request"},
		"an unknown application":        {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", "nope"), 400, "invalid_target"},
		"an application with no runner": {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", "hanzo-cli"), 400, "invalid_target"},
		"an org that is no name":        {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "for", "Acme"), 400, "invalid_request"},
		"an org the person only is in":  {r.bearer(t, carol), runnerOrgBody("acme"), 403, "access_denied"},
		"an org the person is not in":   {r.bearer(t, dave), runnerOrgBody("acme"), 403, "access_denied"},
		"the reserved org":              {r.bearer(t, z), runnerOrgBody("admin"), 403, "access_denied"},
		"a SuperAdmin's own":            {r.bearer(t, z), runnerOwnBody(), 403, "access_denied"},
		"a brand's directory":           {r.bearer(t, alice), runnerOrgBody("hanzo-id"), 403, "access_denied"},
		"a ttl past 720h":               {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "721h"), 400, "invalid_request"},
		"a ttl under a minute":          {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "59s"), 400, "invalid_request"},
		"a ttl that is no duration":     {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "banana"), 400, "invalid_request"},
		"a negative ttl":                {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "-5h"), 400, "invalid_request"},
		"a name that is too long":       {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", longName), 400, "invalid_request"},
		"a name with a control":         {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", "a\nb"), 400, "invalid_request"},
		"a field nobody reads":          {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "audience", "hanzo-cloud"), 400, "invalid_request"},
		"a body that is no object":      {r.bearer(t, alice), []string{"runner"}, 400, "invalid_request"},
		"a body past its bound":         {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", strings.Repeat("n", 2*runnerBodyLimit)), 400, "invalid_request"},
		"an application's own token":    {bearerOf(t, r.db, r.cli, alice, func(id *Identity) { id.Type = schema.Program }), runnerOrgBody("acme"), 403, "access_denied"},
		"an impersonation":              {bearerOf(t, r.db, r.cli, alice, func(id *Identity) { id.Act, id.Imp = &Actor{Sub: "admin/z"}, true }), runnerOrgBody("acme"), 403, "access_denied"},
		"an actor's token":              {bearerOf(t, r.db, r.cli, alice, func(id *Identity) { id.Act = &Actor{Sub: "admin/z"} }), runnerOrgBody("acme"), 403, "access_denied"},
		"a token of a tenant's own app": {bearerOf(t, r.db, r.tenantClient(t), alice, nil), runnerOrgBody("acme"), 403, "access_denied"},
		"a token of an unknown app":     {bearerOf(t, r.db, &schema.Application{ClientId: "ghost", Organization: "hanzo", Cert: "cert-hanzo-cli", Owner: "admin"}, alice, nil), runnerOrgBody("acme"), 403, "access_denied"},
		"the same person, served":       {bearerOf(t, r.db, r.cli, alice, nil), runnerOrgBody("acme"), 200, ""}, // the control
	} {
		status, got := r.issue(t, tc.bearer, tc.body)
		if status != tc.status || runnerErrorOf(got) != tc.code {
			t.Errorf("%s: %d %v, want %d %q", name, status, got, tc.status, tc.code)
		}
	}

	// the control above wrote the only row; nothing refused wrote one
	if rows := r.audit(t, schema.ActionRunnerIssue); len(rows) != 1 {
		t.Errorf("%d issues on the trail, want the one that was served", len(rows))
	}

	// a person who is gone, banned or a machine holds nothing
	for name, edit := range map[string]func(*schema.User){
		"a deleted person": func(u *schema.User) { u.IsDeleted = true },
		"a banned person":  func(u *schema.User) { u.IsForbidden = true },
		"a machine":        func(u *schema.User) { u.Type = schema.ServiceAccount },
	} {
		u := r.person(t, "acme", strings.ReplaceAll(strings.ToLower(name), " ", "-"), true, nil)
		bearer := r.bearer(t, u)
		keep(t, r.db, u, edit)
		if status, got := r.issue(t, bearer, runnerOrgBody("acme")); status < 400 {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
}

// tenantClient is an application a tenant registered: owned by the tenant, never by the
// platform, and signing with a cert of the platform's so that its tokens verify.
func (r *runnerRig) tenantClient(t *testing.T) *schema.Application {
	t.Helper()
	a := orm.New[schema.Application](r.db)
	a.Owner, a.Name, a.ClientId, a.Organization, a.Cert = "acme", "acme-app", "acme-app", "acme", "cert-hanzo-cli"
	a.ExpireInHours = 1
	a.SetId("acme/acme-app")
	if err := a.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed a tenant's application: %v", err)
	}
	return a
}

// A runner's own access token is no bearer, anywhere IAM reads one, and no subject_token;
// nor is the credential, which is not an access token at all.
func TestARunnerTokenIsNoBearer(t *testing.T) {
	t.Setenv("IAM_TOKEN_EXCHANGE_APPS", "exchanger")
	r := newRunnerRig(t)
	seedApp(t, r.db, appOpts{clientID: "exchanger", secret: "s3cret"})
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	access := tok["access_token"].(string)

	if _, err := VerifyToken(tctx(), r.db, access); !errors.Is(err, errRunnerBearer) {
		t.Errorf("VerifyToken(a runner's token) = %v, want errRunnerBearer", err)
	}
	if _, err := VerifyToken(tctx(), r.db, credential); err == nil {
		t.Error("the credential was read as a bearer")
	}
	// not to ask for a credential, nor to end one
	if status, got := r.issue(t, access, runnerOrgBody("acme")); status != 401 {
		t.Errorf("a runner token asked for a credential: %d %v", status, got)
	}
	if status, got := r.issue(t, credential, runnerOrgBody("acme")); status != 401 {
		t.Errorf("a credential asked for a credential: %d %v", status, got)
	}
	// nor does a token that has only the scope, without the marker, get through
	signer, err := signerFor(tctx(), r.db, r.factory, "https://hanzo.id", origin{})
	if err != nil {
		t.Fatal(err)
	}
	u := r.person(t, "acme", "erin", true, nil)
	claims, err := signer.claims(identityOf(tctx(), r.db, u), "hanzo", jwt.ClaimStrings{"hanzo-git"}, "hanzo-git", "openid runner", "access-token", time.Hour, nowFunc())
	if err != nil {
		t.Fatal(err)
	}
	bare, err := signer.signTyped(claims, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(tctx(), r.db, bare); !errors.Is(err, errRunnerBearer) {
		t.Errorf("VerifyToken(a token naming runner with no marker) = %v, want errRunnerBearer", err)
	}
	// and the RFC 8693 exchange refuses to act for it
	form := url.Values{
		"grant_type": {grantTypeTokenExchange}, "client_id": {"exchanger"}, "client_secret": {"s3cret"},
		"subject_token": {access}, "subject_token_type": {subjectTokenTypeAccess},
	}
	resp, got := postToken(t, r.app, form)
	if resp.StatusCode != 400 || runnerErrorOf(got) != "invalid_grant" {
		t.Errorf("a runner token was exchanged: %d %v", resp.StatusCode, got)
	}
}

// A credential is exchanged for exactly what it is: its application, the scope runner,
// and a life that only shortens.
func TestRunnerCredentialYieldsWhatItIs(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerWith(runnerOrgBody("acme"), "ttl", "30m"))

	for name, extra := range map[string]url.Values{
		"another resource": {"resource": {"hanzo-cloud"}},
		"another audience": {"audience": {"hanzo-cloud"}},
	} {
		if status, got := r.exchange(t, credential, extra); status != 400 || runnerErrorOf(got) != "invalid_target" {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
	for name, scope := range map[string]string{"openid": "openid", "runner beside openid": "runner openid", "write:repository": "write:repository"} {
		if status, got := r.exchange(t, credential, url.Values{"scope": {scope}}); status != 400 || runnerErrorOf(got) != "invalid_scope" {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}

	// the caller may ask for less life, and never more
	if status, tok := r.exchange(t, credential, url.Values{"lifetime": {"60"}}); status != 200 || tok["expires_in"] != float64(60) {
		t.Errorf("lifetime 60: %d %v", status, tok)
	}
	if status, tok := r.exchange(t, credential, url.Values{"lifetime": {"86400"}}); status != 200 || tok["expires_in"] != float64(720) {
		t.Errorf("lifetime 86400: %d %v", status, tok)
	}
	// and an access token never outlives its credential
	*clock = clock.Add(25 * time.Minute)
	status, tok := r.exchange(t, credential, nil)
	if status != 200 || tok["expires_in"] != float64(300) {
		t.Errorf("five minutes from the end: %d %v", status, tok)
	}
	if c := r.claims(t, tok["access_token"]); c.ExpiresAt.Time.After(clock.Add(5 * time.Minute)) {
		t.Errorf("the token ends at %v, past the credential's", c.ExpiresAt.Time)
	}
	*clock = clock.Add(6 * time.Minute)
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" {
		t.Errorf("an expired credential: %d %v", status, got)
	}
}

// The credential is a secret of the form body: in a URL it exchanges nothing.
func TestRunnerCredentialIsReadFromTheBodyOnly(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	req := formReq("POST", PathToken+"?assertion="+url.QueryEscape(credential), url.Values{"grant_type": {grantTypeAssertion}})
	resp, raw := do(t, r.app, req)
	got := decode(t, raw)
	if resp.StatusCode != 400 || runnerErrorOf(got) != "invalid_request" {
		t.Errorf("a credential in the query string: %d %v", resp.StatusCode, got)
	}
}

// Revoking ends the credential at its next exchange, for whoever may revoke it and for
// nobody else; a stranger is told only that it is not there.
func TestRunnerCredentialIsRevoked(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})
	carol := r.person(t, "hanzo", "carol", false, map[string]string{"acme": store.RoleMember})
	dave := r.person(t, "lux", "dave", false, nil)
	z := r.person(t, "admin", "z", true, nil)

	id, credential := r.held(t, alice, runnerOrgBody("acme"))
	for name, u := range map[string]*schema.User{"a member": carol, "a stranger": dave} {
		if status := r.revoke(t, r.bearer(t, u), id); status != 404 {
			t.Errorf("%s revoking: %d, want 404", name, status)
		}
	}
	if status := r.revoke(t, "", id); status != 401 {
		t.Errorf("no bearer revoking: %d, want 401", status)
	}
	if status := r.revoke(t, r.bearer(t, alice), "rcr_nothing"); status != 404 {
		t.Errorf("an id that is none: %d, want 404", status)
	}
	if status, tok := r.exchange(t, credential, nil); status != 200 {
		t.Fatalf("nothing was revoked yet: %d %v", status, tok)
	}

	// another owner of the org ends it
	if status := r.revoke(t, r.bearer(t, bob), id); status != 204 {
		t.Fatalf("an owner of the org revoking: %d", status)
	}
	if status := r.revoke(t, r.bearer(t, alice), id); status != 204 {
		t.Errorf("revoking twice: %d, want 204", status)
	}
	status, got := r.exchange(t, credential, nil)
	if status != 400 || runnerErrorOf(got) != "invalid_grant" {
		t.Errorf("a revoked credential: %d %v", status, got)
	}
	row, _ := store.GetRunnerCredential(tctx(), r.db, id)
	if row == nil || !row.Revoked || row.RevokedBy != "hanzo/bob" || row.RevokedTime == "" {
		t.Errorf("row %+v", row)
	}
	if rows := r.audit(t, schema.ActionRunnerRevoke); len(rows) != 1 || rows[0].User != "hanzo/bob" || rows[0].Organization != "acme" {
		t.Errorf("revocations on the trail: %+v", rows)
	}
	// the refusal of a known credential is on the trail beside the exchange it followed
	refusals := 0
	rows := r.audit(t, schema.ActionRunnerExchange)
	for _, row := range rows {
		if row.StatusCode == 400 {
			refusals++
		}
	}
	if len(rows) != 2 || refusals != 1 {
		t.Errorf("exchanges on the trail: %d rows, %d refused", len(rows), refusals)
	}

	// a person's own credential is ended by that person, or by a SuperAdmin, and by no
	// administrator of their home org
	own, _ := r.held(t, carol, runnerOwnBody())
	if status := r.revoke(t, r.bearer(t, alice), own); status != 404 {
		t.Errorf("another administrator revoking a person's own: %d, want 404", status)
	}
	if status := r.revoke(t, r.bearer(t, z), own); status != 204 {
		t.Errorf("a SuperAdmin revoking: %d, want 204", status)
	}
	other, _ := r.held(t, carol, runnerOwnBody())
	if status := r.revoke(t, r.bearer(t, carol), other); status != 204 {
		t.Errorf("the person revoking their own: %d, want 204", status)
	}
}

// IAM asks again at every exchange: whoever stopped being the person, or stopped
// owning the org, or whose sessions were voided, holds nothing.
func TestRunnerCredentialEndsWithItsPerson(t *testing.T) {
	for name, undo := range map[string]func(*testing.T, *runnerRig, *schema.User){
		"the person stopped owning the org": func(t *testing.T, r *runnerRig, u *schema.User) {
			if _, err := store.DeleteMembership(tctx(), r.db, u.Owner+"/"+u.Name, "acme"); err != nil {
				t.Fatal(err)
			}
		},
		"the person was demoted": func(t *testing.T, r *runnerRig, u *schema.User) {
			row, err := store.GetMembership(tctx(), r.db, u.Owner+"/"+u.Name, "acme")
			if err != nil || row == nil {
				t.Fatalf("membership: %v", err)
			}
			row.Role = store.RoleMember
			if err := row.UpdateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
		},
		"the person was banned": func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.IsForbidden = true })
		},
		"the person was deleted": func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.IsDeleted = true })
		},
		"the person's sessions were voided": func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.Epoch = nowFunc().Unix() })
		},
		"the person became a machine": func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.Type = schema.ServiceAccount })
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunnerRig(t)
			pinClock(t)
			bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})
			_, credential := r.held(t, bob, runnerOrgBody("acme"))
			if status, tok := r.exchange(t, credential, nil); status != 200 {
				t.Fatalf("before: %d %v", status, tok)
			}
			undo(t, r, bob)
			if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" {
				t.Errorf("after: %d %v", status, got)
			}
		})
	}
}

// Deleting an account removes the credentials it issued; deleting an org, the ones that
// act for it. Left behind, each would be the next holder of the name's.
func TestRunnerCredentialIsRemovedWithItsOwner(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})
	viaAlice, credential := r.held(t, alice, runnerOrgBody("acme"))
	viaBob, _ := r.held(t, bob, runnerOrgBody("acme"))
	own, _ := r.held(t, bob, runnerOwnBody())

	if err := store.DeleteUser(tctx(), r.db, alice); err != nil {
		t.Fatal(err)
	}
	if row, _ := store.GetRunnerCredential(tctx(), r.db, viaAlice); row != nil {
		t.Error("a deleted account's credential is still stored")
	}
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" {
		t.Errorf("a deleted account's credential: %d %v", status, got)
	}
	for _, id := range []string{viaBob, own} {
		if row, _ := store.GetRunnerCredential(tctx(), r.db, id); row == nil {
			t.Errorf("%s went with another account", id)
		}
	}
	if err := store.ForgetOrg(tctx(), r.db, "acme"); err != nil {
		t.Fatal(err)
	}
	if row, _ := store.GetRunnerCredential(tctx(), r.db, viaBob); row != nil {
		t.Error("a deleted org's credential is still stored")
	}
	if row, _ := store.GetRunnerCredential(tctx(), r.db, own); row == nil {
		t.Error("a person's own credential went with an org")
	}
}

// Nothing that merely looks like a credential is one: IAM's own typ, issuer, id and
// client, and a row, or it is another grant's to refuse.
func TestRunnerCredentialIsNotForged(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	id, credential := r.held(t, alice, runnerOrgBody("acme"))
	now := nowFunc()
	signer, err := signerFor(tctx(), r.db, r.factory, "https://hanzo.id", origin{})
	if err != nil {
		t.Fatal(err)
	}
	assertion := func(subject, client, typ string, until time.Duration) string {
		t.Helper()
		tok, err := signer.signTyped(runnerAssertionClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "https://hanzo.id", Subject: subject, Audience: jwt.ClaimStrings{"https://hanzo.id"},
				ExpiresAt: jwt.NewNumericDate(now.Add(until)), NotBefore: jwt.NewNumericDate(now), IssuedAt: jwt.NewNumericDate(now),
			},
			ClientId: client,
		}, typ)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	fresh, err := newPrefixedID(runnerIDPrefix)
	if err != nil {
		t.Fatal(err)
	}
	// one character of the signature, well inside it, so that it cannot decode to the same bytes
	flipped := []byte(credential)
	at := len(flipped) - 10
	flipped[at] = map[bool]byte{true: 'B', false: 'A'}[flipped[at] == 'A']
	tampered := string(flipped)

	for name, forged := range map[string]string{
		"an id that has no row":    assertion(fresh, "hanzo-git", runnerCredentialTyp, time.Hour),
		"another client":           assertion(id, "hanzo-cli", runnerCredentialTyp, time.Hour),
		"an id that is no id":      assertion("acme/alice", "hanzo-git", runnerCredentialTyp, time.Hour),
		"no typ":                   assertion(id, "hanzo-git", "", time.Hour),
		"an agent's typ":           assertion(id, "hanzo-git", agentAssertionTyp, time.Hour),
		"an expired assertion":     assertion(id, "hanzo-git", runnerCredentialTyp, -time.Hour),
		"a signature that is not":  tampered,
		"an access token":          r.bearer(t, alice),
		"something that is no JWT": "nope",
	} {
		status, got := r.exchange(t, forged, nil)
		if status == 200 || got["access_token"] != nil {
			t.Errorf("%s was exchanged: %d %v", name, status, got)
		}
	}
	// the real one still is
	if status, tok := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("the credential: %d %v", status, tok)
	}
}

// One person is held to so many credentials an hour and so many at once, and the 429
// says when to ask again.
func TestRunnerCredentialsAreLimited(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	body := runnerWith(runnerOrgBody("acme"), "ttl", "720h")
	for i := 0; i < runnerIssuesPerPerson; i++ {
		if status, got := r.issue(t, r.bearer(t, alice), body); status != 200 {
			t.Fatalf("issue %d: %d %v", i, status, got)
		}
	}
	req := jsonReq("POST", PathCredentials, body)
	req.Header.Set("Authorization", "Bearer "+r.bearer(t, alice))
	resp, raw := do(t, r.app, req)
	if got := decode(t, raw); resp.StatusCode != 429 || runnerErrorOf(got) != "rate_limited" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("past the hour's limit: %d %v", resp.StatusCode, got)
	}

	// the next hour: more, up to the live ceiling
	*clock = clock.Add(runnerIssueWindow + time.Second)
	for i := runnerIssuesPerPerson; i < runnerLivePerPerson; i++ {
		if status, got := r.issue(t, r.bearer(t, alice), body); status != 200 {
			t.Fatalf("issue %d: %d %v", i, status, got)
		}
	}
	if status, got := r.issue(t, r.bearer(t, alice), body); status != 403 || runnerErrorOf(got) != "access_denied" {
		t.Fatalf("past the live ceiling: %d %v", status, got)
	}
}
