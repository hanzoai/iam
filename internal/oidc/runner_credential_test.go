// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential, driven through the real router the way its holders drive it: a
// person asks for one with their own access token, the Factory's runner exchanges it at
// the token endpoint, and the person or their org's administrator ends it.

// runnerKid is the runner key's name, and so its `kid`.
const runnerKid = "cert-runner"

// runnerRig is the Factory's own application, the platform applications a person signs in
// through, the runner key, and a store the tests seed people into.
type runnerRig struct {
	app     *zip.App
	db      orm.DB
	factory *schema.Application
	cli     *schema.Application // lists the credentials, issues them
	web     *schema.Application // confidential, with real grants; issues them
	console *schema.Application // a platform application that is no issuer
	keyPEM  string              // the runner key mounted for runnerKid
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
	runnerListed(t)
	t.Setenv(envRunnerIssuers, "hanzo-cli hanzo-web")
	runnerIssues = newBudget(runnerIssueWindow, runnerIssuesPerPerson)
	runnerExchanges = newBudget(runnerExchangeWindow, runnerExchangesPerCredential)
	runnerRefusals = newBudget(time.Hour, runnerRefusalsPerCredential)
	app, db := newServer(t)
	mounted := seedRunnerCert(t, db)
	return &runnerRig{
		app: app, db: db, keyPEM: mounted,
		factory: seedApp(t, db, appOpts{clientID: "hanzo-git"}),
		cli:     seedApp(t, db, appOpts{clientID: "hanzo-cli"}),
		web:     seedApp(t, db, appOpts{clientID: "hanzo-web", secret: "s3cret", redirectURIs: []string{testRedirect}, refreshHours: 24}),
		console: seedApp(t, db, appOpts{clientID: "hanzo-console"}),
	}
}

// seedRunnerCert declares the runner key and mounts its own material: a key of its own,
// never the one the published certs share. It returns the mounted PEM.
func seedRunnerCert(t *testing.T, db orm.DB) string {
	t.Helper()
	return seedRunnerCertNamed(t, db, runnerKid, "2020-01-01T00:00:00Z")
}

// seedRunnerCertNamed declares a runner key named name, created at created (RFC 3339: the
// newest key declared for runnerKeyAge signs), with its certificate and a key of its own
// mounted. It returns the mounted PEM.
func seedRunnerCertNamed(t *testing.T, db orm.DB, name, created string) string {
	t.Helper()
	return seedRunnerCertWith(t, db, name, created, nil)
}

// seedRunnerCertWith is seedRunnerCertNamed for a cert the test then edits before it is
// stored, to declare one that is no runner key.
func seedRunnerCertWith(t *testing.T, db orm.DB, name, created string, edit func(*schema.Cert)) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := orm.New[schema.Cert](db)
	c.Owner, c.Name, c.Scope, c.Type, c.CryptoAlgorithm = "admin", name, schema.CertRunner, "x509", "RS256"
	c.CreatedTime = created
	c.Certificate = selfSignedPEM(t, k)
	if edit != nil {
		edit(c)
	}
	mounted := rsaKeyToPEM(t, k)
	keyring.Set(name, mounted)
	t.Cleanup(func() { keyring.Forget(name) })
	c.SetId("admin/" + name)
	if err := c.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed the runner cert %s: %v", name, err)
	}
	return mounted
}

// removeRunnerCert ends a runner key as an operator does: its row goes, and its PEM with it.
func removeRunnerCert(t *testing.T, db orm.DB, name string) {
	t.Helper()
	row, err := orm.Get[schema.Cert](db, "admin/"+name)
	if err != nil {
		t.Fatalf("load the runner cert %s: %v", name, err)
	}
	if err := row.DeleteCtx(tctx()); err != nil {
		t.Fatalf("remove the runner cert %s: %v", name, err)
	}
	keyring.Forget(name)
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

// row records the grant of an access token, as the token endpoint does: the hash the
// token is found by, whose it is, and when that person last proved who they are (at, unix
// seconds; zero is a grant that records none).
func (r *runnerRig) row(t *testing.T, bearer string, a *schema.Application, user string, at int64) {
	t.Helper()
	row := &schema.Token{
		Owner: a.Owner, Application: a.Name, Organization: a.Organization, User: user,
		Scope: "openid", TokenType: "Bearer", AccessTokenHash: hashToken(bearer), AuthTime: at,
	}
	row.Name = "t-" + hashToken(bearer)[:32]
	if err := store.PersistToken(tctx(), r.db, row); err != nil {
		t.Fatalf("record the grant: %v", err)
	}
}

// tokenFor is an access token a issued to u, whose grant records a sign-in at at.
func (r *runnerRig) tokenFor(t *testing.T, a *schema.Application, u *schema.User, edit func(*Identity), at int64) string {
	t.Helper()
	bearer := bearerOf(t, r.db, a, u, edit)
	r.row(t, bearer, a, u.Owner+"/"+u.Name, at)
	return bearer
}

// bearer is the person's own access token, issued through the platform application they
// sign in with, to a sign-in made now.
func (r *runnerRig) bearer(t *testing.T, u *schema.User) string {
	t.Helper()
	return r.tokenFor(t, r.cli, u, nil, nowFunc().Unix())
}

func (r *runnerRig) issueResp(t *testing.T, bearer string, body any) (*http.Response, map[string]any) {
	t.Helper()
	req := jsonReq("POST", PathCredentials, body)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, raw := do(t, r.app, req)
	return resp, decode(t, raw)
}

func (r *runnerRig) issue(t *testing.T, bearer string, body any) (int, map[string]any) {
	t.Helper()
	resp, got := r.issueResp(t, bearer, body)
	return resp.StatusCode, got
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

// list is what GET /v1/iam/credentials answers a bearer: the status, and the credentials.
func (r *runnerRig) list(t *testing.T, bearer string) (int, []map[string]any) {
	t.Helper()
	status, items, _ := r.page(t, bearer, "")
	return status, items
}

// page is one page of the listing, from the credential after names (the ended ones only)
// when it names one: the status, the credentials, and where to read on from ("" at the end).
func (r *runnerRig) page(t *testing.T, bearer, after string) (int, []map[string]any, string) {
	t.Helper()
	path := PathCredentials
	if after != "" {
		path += "?after=" + url.QueryEscape(after)
	}
	req := formReqNoBody("GET", path)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, raw := do(t, r.app, req)
	got := decode(t, raw)
	var out []map[string]any
	if items, _ := got["credentials"].([]any); items != nil {
		for _, it := range items {
			m, _ := it.(map[string]any)
			out = append(out, m)
		}
	}
	next, _ := got["next"].(string)
	return resp.StatusCode, out, next
}

// listed is the ids a person's listing names.
func (r *runnerRig) listed(t *testing.T, u *schema.User) []string {
	t.Helper()
	status, items := r.list(t, r.bearer(t, u))
	if status != 200 {
		t.Fatalf("list for %s/%s: %d", u.Owner, u.Name, status)
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it["id"].(string))
	}
	return ids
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

// plant stores a credential row for u and signs its assertion without asking the issue
// endpoint, the way a row that outlived a rule that changed since stands: for the cases
// the endpoint refuses today and an exchange must refuse all the same.
func (r *runnerRig) plant(t *testing.T, u *schema.User, kind, forOwner string) (id, credential string) {
	t.Helper()
	now := nowFunc()
	until := now.Add(time.Hour)
	id = r.stored(t, u, kind, forOwner, now, until, false)
	credential, err := runnerAssertionFor(tctx(), r.db, r.factory, id, "https://hanzo.id", now, until, origin{})
	if err != nil {
		t.Fatal(err)
	}
	return id, credential
}

// stored writes a credential row of u's, made at created and good until until, revoked or
// not, and returns its id.
func (r *runnerRig) stored(t *testing.T, u *schema.User, kind, forOwner string, created, until time.Time, revoked bool) string {
	t.Helper()
	id, err := newPrefixedID(runnerIDPrefix)
	if err != nil {
		t.Fatal(err)
	}
	row := &schema.RunnerCredential{
		Org: forOwner, Kind: kind, For: forOwner, Subject: subjectOf(u), User: u.Owner + "/" + u.Name,
		Client: r.factory.ClientId, Expires: until.UTC().Format(time.RFC3339), Revoked: revoked,
	}
	row.Owner, row.Name = r.factory.Owner, id
	row.CreatedTime = created.UTC().Format(time.RFC3339)
	stored := orm.New[schema.RunnerCredential](r.db)
	model := stored.Model
	*stored = *row
	stored.Model = model
	stored.SetId(row.Owner + "/" + row.Name)
	if err := stored.CreateCtx(tctx()); err != nil {
		t.Fatalf("store a credential: %v", err)
	}
	return id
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
	return map[string]any{"for": org, "scope": "runner", "resource": "hanzo-git", "ttl": "168h", "name": "ci"}
}

func runnerOwnBody() map[string]any {
	return map[string]any{"scope": "runner", "resource": "hanzo-git", "ttl": "168h", "name": "laptop"}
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

func runnerWhyOf(m map[string]any) string {
	s, _ := m["error_description"].(string)
	return s
}

// An organization's administrator holds a credential for it; exchanging it yields the
// access token the Factory reads: the person, the org alone and first, the scope, the
// Factory's own client, the marker, a short life, and the runner key's signature.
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
	if expires, err := time.Parse(time.RFC3339, got["expires"].(string)); err != nil || !expires.Equal(clock.Add(168*time.Hour).UTC().Truncate(time.Second)) {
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
		row.User != "acme/alice" || row.Client != "hanzo-git" || row.Label != "ci" || row.Revoked || row.Used != "" {
		t.Fatalf("row %+v", row)
	}

	status, tok := r.exchange(t, credential, url.Values{"resource": {"hanzo-git"}, "scope": {"runner"}})
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	if tok["token_type"] != "Bearer" || tok["scope"] != "runner" || tok["expires_in"] != float64(720) {
		t.Fatalf("answer %v", tok)
	}
	access := tok["access_token"].(string)
	c := r.claims(t, access)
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
	// signed under the runner key, which is the only key it verifies under
	header, _, err := jwt.NewParser().ParseUnverified(access, &jwt.RegisteredClaims{})
	if err != nil || header.Header["kid"] != runnerKid {
		t.Fatalf("the token names key %v (%v), want %s", header.Header["kid"], err, runnerKid)
	}

	// the exchange stamps the credential's use
	if row, _ = store.GetRunnerCredential(tctx(), r.db, id); row == nil || row.Used != clock.UTC().Format(time.RFC3339) {
		t.Fatalf("row after the exchange %+v, want it used at %s", row, clock.UTC().Format(time.RFC3339))
	}

	// each act is on the trail, under the org it acts for, and none holds the credential
	for action, n := range map[string]int{schema.ActionRunnerIssue: 1, schema.ActionRunnerExchange: 1, schema.ActionRunnerRevoke: 0} {
		rows := r.audit(t, action)
		if len(rows) != n {
			t.Fatalf("%s: %d rows, want %d", action, len(rows), n)
		}
		for _, row := range rows {
			if row.Organization != "acme" || row.Owner != "acme" || row.User != "acme/alice" || !strings.Contains(row.Object, id) ||
				strings.Contains(row.Object, credential) || strings.Contains(row.Object, access) {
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

// What a person may ask for is the person's own, or an org they own or administer that the
// platform does not run, for the Factory's client and the scope `runner`, and nothing else;
// every refusal is answered for its own reason and none writes a credential.
func TestRunnerCredentialIsRefused(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	carol := r.person(t, "hanzo", "carol", false, map[string]string{"acme": store.RoleMember})
	dave := r.person(t, "lux", "dave", false, nil)
	z := r.person(t, "admin", "z", true, map[string]string{"acme": store.RoleOwner})
	if !z.SuperAdmin() {
		t.Fatal("premise: admin/z is a SuperAdmin")
	}
	lena := r.person(t, "lux", "lena", true, nil)
	dir := r.person(t, "acme", "dir", true, map[string]string{"hanzo-id": store.RoleOwner})
	estate := r.person(t, "acme", "estate", true, map[string]string{"hanzoai": store.RoleOwner})
	longName := strings.Repeat("n", runnerLabelMax+1)
	now := clock.Unix()
	denied := "a runner credential is held by a person for themselves, or by an owner or administrator for their org"
	scope := "a runner credential carries the scope runner and no other"
	shape := "the body must be a JSON object of for, scope, resource, ttl and name"
	notIssuer := "this application may not issue runner credentials"
	signIn := "sign in again: a runner credential is issued within 10 minutes of a sign-in"
	target := "that application takes no runner credential"
	ghost := &schema.Application{ClientId: "ghost", Organization: "hanzo", Cert: "cert-hanzo-cli", Owner: "admin"}

	for name, tc := range map[string]struct {
		bearer string
		body   any
		status int
		code   string
		why    string // "" is not asserted: the words are another package's
	}{
		"no bearer":                       {"", runnerOrgBody("acme"), 401, "invalid_token", "present your own access token"},
		"a garbage bearer":                {"x.y.z", runnerOrgBody("acme"), 401, "invalid_token", "the access token is not valid"},
		"another scope":                   {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", "read:repository"), 400, "invalid_scope", scope},
		"runner beside another":           {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", "openid runner"), 400, "invalid_scope", scope},
		"no scope":                        {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "scope", nil), 400, "invalid_scope", scope},
		"no resource":                     {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", nil), 400, "invalid_request", "resource names the application the credential is for"},
		"an unknown application":          {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", "nope"), 400, "invalid_target", target},
		"an application off the list":     {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "resource", "hanzo-cli"), 400, "invalid_target", target},
		"an org that is no name":          {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "for", "Acme"), 400, "invalid_request", ""},
		"an org the person only is in":    {r.bearer(t, carol), runnerOrgBody("acme"), 403, "access_denied", denied},
		"an org the person is not in":     {r.bearer(t, dave), runnerOrgBody("acme"), 403, "access_denied", denied},
		"the reserved org":                {r.bearer(t, z), runnerOrgBody("admin"), 403, "access_denied", denied},
		"a SuperAdmin's own":              {r.bearer(t, z), runnerOwnBody(), 403, "access_denied", denied},
		"a SuperAdmin's org they own":     {r.bearer(t, z), runnerOrgBody("acme"), 403, "access_denied", denied},
		"a SuperAdmin's brand org":        {r.bearer(t, z), runnerOrgBody("hanzo"), 403, "access_denied", denied},
		"a directory the person owns":     {r.bearer(t, dir), runnerOrgBody("hanzo-id"), 403, "access_denied", denied},
		"a ttl past 168h":                 {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "169h"), 400, "invalid_request", "ttl is a duration from 1m to 168h"},
		"a ttl of the old ceiling":        {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "720h"), 400, "invalid_request", "ttl is a duration from 1m to 168h"},
		"a ttl under a minute":            {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "59s"), 400, "invalid_request", "ttl is a duration from 1m to 168h"},
		"a ttl that is no duration":       {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "banana"), 400, "invalid_request", "ttl is a duration from 1m to 168h"},
		"a negative ttl":                  {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "ttl", "-5h"), 400, "invalid_request", "ttl is a duration from 1m to 168h"},
		"a name that is too long":         {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", longName), 400, "invalid_request", "name is at most 64 characters, with no control characters"},
		"a name with a control":           {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", "a\nb"), 400, "invalid_request", "name is at most 64 characters, with no control characters"},
		"a field nobody reads":            {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "audience", "hanzo-cloud"), 400, "invalid_request", shape},
		"a body that is no object":        {r.bearer(t, alice), []string{"runner"}, 400, "invalid_request", shape},
		"a body past its bound":           {r.bearer(t, alice), runnerWith(runnerOrgBody("acme"), "name", strings.Repeat("n", 2*runnerBodyLimit)), 400, "invalid_request", "the body must be a JSON object"},
		"an application's own token":      {r.tokenFor(t, r.cli, alice, func(id *Identity) { id.Type = schema.Program }, now), runnerOrgBody("acme"), 403, "access_denied", "present the access token of your own sign-in"},
		"an impersonation":                {r.tokenFor(t, r.cli, alice, func(id *Identity) { id.Act, id.Imp = &Actor{Sub: "admin/z"}, true }, now), runnerOrgBody("acme"), 403, "access_denied", "present the access token of your own sign-in"},
		"an actor's token":                {r.tokenFor(t, r.cli, alice, func(id *Identity) { id.Act = &Actor{Sub: "admin/z"} }, now), runnerOrgBody("acme"), 403, "access_denied", "present the access token of your own sign-in"},
		"a token of a tenant's own app":   {r.tokenFor(t, r.tenantClient(t), alice, nil, now), runnerOrgBody("acme"), 403, "access_denied", notIssuer},
		"a token of an unknown app":       {r.tokenFor(t, ghost, alice, nil, now), runnerOrgBody("acme"), 403, "access_denied", notIssuer},
		"a token of an app not an issuer": {r.tokenFor(t, r.console, alice, nil, now), runnerOrgBody("acme"), 403, "access_denied", notIssuer},
		"a sign-in past ten minutes":      {r.tokenFor(t, r.cli, alice, nil, now-int64(runnerRecent/time.Second)-1), runnerOrgBody("acme"), 401, "insufficient_user_authentication", signIn},
		"a grant that records no sign-in": {r.tokenFor(t, r.cli, alice, nil, 0), runnerOrgBody("acme"), 401, "insufficient_user_authentication", signIn},
		"a token whose grant is unknown":  {bearerOf(t, r.db, r.cli, alice, nil), runnerOrgBody("acme"), 401, "insufficient_user_authentication", signIn},
		"a grant that is another's": {func() string {
			b := bearerOf(t, r.db, r.cli, alice, nil)
			r.row(t, b, r.cli, "hanzo/carol", now)
			return b
		}(), runnerOrgBody("acme"), 401, "insufficient_user_authentication", signIn},
		"a sign-in at the ten minutes": {r.tokenFor(t, r.cli, alice, nil, now-int64(runnerRecent/time.Second)), runnerOrgBody("acme"), 200, "", ""}, // the boundary
		"the same person, served":      {r.bearer(t, alice), runnerOrgBody("acme"), 200, "", ""},                                                    // the control
		// a named administrator of an org the platform runs holds a credential for it: a
		// runner is its own person's or org's, and the platform's staff share no identity
		"a brand the person administers":         {r.bearer(t, lena), runnerOrgBody("lux"), 200, "", ""},
		"the estate's namespace the person owns": {r.bearer(t, estate), runnerOrgBody("hanzoai"), 200, "", ""},
		// and holds it for that org: the platform's authority is never carried in a person's own runner
		"a brand's administrator, for themselves":      {r.bearer(t, lena), runnerOwnBody(), 403, "access_denied", denied},
		"the estate's namespace owner, for themselves": {r.bearer(t, estate), runnerOwnBody(), 403, "access_denied", denied},
	} {
		status, got := r.issue(t, tc.bearer, tc.body)
		if status != tc.status || runnerErrorOf(got) != tc.code || (tc.why != "" && runnerWhyOf(got) != tc.why) {
			t.Errorf("%s: %d %v, want %d %q %q", name, status, got, tc.status, tc.code, tc.why)
		}
	}

	// the four above that were served wrote the only rows; nothing refused wrote one
	if rows := r.audit(t, schema.ActionRunnerIssue); len(rows) != 4 {
		t.Errorf("%d issues on the trail, want the four that were served", len(rows))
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
		if status, got := r.issue(t, bearer, runnerOrgBody("acme")); status < 400 || runnerErrorOf(got) == "" {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
	if rows := r.audit(t, schema.ActionRunnerIssue); len(rows) != 4 {
		t.Errorf("%d issues on the trail after the refused persons, want 4", len(rows))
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
// nor is the credential, which is not an access token at all. Each is refused for its own
// reason, which the test names.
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

	// the runner's token verifies as what it is, under the runner key, and is a bearer nowhere
	if _, err := verifyToken(tctx(), r.db, access); err != nil {
		t.Fatalf("the runner's token does not verify as itself: %v", err)
	}
	if _, err := VerifyToken(tctx(), r.db, access); !errors.Is(err, errRunnerBearer) {
		t.Errorf("VerifyToken(a runner's token) = %v, want errRunnerBearer", err)
	}
	if _, err := verifyIssuedBearer(tctx(), r.db, access); !errors.Is(err, errRunnerBearer) {
		t.Errorf("verifyIssuedBearer(a runner's token) = %v, want errRunnerBearer", err)
	}
	if _, err := verifyHint(tctx(), r.db, access); !errors.Is(err, errRunnerBearer) {
		t.Errorf("verifyHint(a runner's token) = %v, want errRunnerBearer", err)
	}
	if _, err := VerifyToken(tctx(), r.db, credential); !errors.Is(err, errNotBearer) {
		t.Errorf("VerifyToken(the credential) = %v, want errNotBearer", err)
	}
	// not to ask for a credential, nor to list or end one: IAM answers that the token is not valid
	for name, bearer := range map[string]string{"a runner's token": access, "a credential": credential} {
		if status, got := r.issue(t, bearer, runnerOrgBody("acme")); status != 401 || runnerErrorOf(got) != "invalid_token" || runnerWhyOf(got) != "the access token is not valid" {
			t.Errorf("%s asked for a credential: %d %v", name, status, got)
		}
		if status, _ := r.list(t, bearer); status != 401 {
			t.Errorf("%s listed the credentials: %d", name, status)
		}
		if status := r.revoke(t, bearer, "rcr_nothing"); status != 401 {
			t.Errorf("%s ended a credential: %d", name, status)
		}
	}
	// a token that has only the scope, signed under an ordinary key, is not one: no key but
	// the runner key signs a runner's token and none of its tokens verifies under another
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
	if _, err := VerifyToken(tctx(), r.db, bare); err == nil || !strings.Contains(err.Error(), "the runner key signs runner tokens only") {
		t.Errorf("VerifyToken(a token naming runner under an ordinary key) = %v, want the runner key's tie", err)
	}
	// and the RFC 8693 exchange refuses to act for it, for being a runner's and no other reason
	form := url.Values{
		"grant_type": {grantTypeTokenExchange}, "client_id": {"exchanger"}, "client_secret": {"s3cret"},
		"subject_token": {access}, "subject_token_type": {subjectTokenTypeAccess},
	}
	resp, got := postToken(t, r.app, form)
	if resp.StatusCode != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "a confined or runner token is not exchanged" {
		t.Errorf("a runner token was exchanged: %d %v", resp.StatusCode, got)
	}
	// the control: the person's own ordinary token is exchanged as it always was
	form.Set("subject_token", r.bearer(t, alice))
	if resp, got := postToken(t, r.app, form); runnerWhyOf(got) == "a confined or runner token is not exchanged" || runnerWhyOf(got) == "subject_token is invalid or expired" {
		t.Errorf("an ordinary token was refused as a runner's: %d %v", resp.StatusCode, got)
	}
}

// A credential is exchanged for exactly what it is: its application, the scope runner, and a
// life that only shortens.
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
	// the assertion ends with the credential, so the verification of it is what answers
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "the credential is invalid or expired" {
		t.Errorf("an expired credential: %d %v", status, got)
	}
	// the row's own expiry is the second line: a row that ends before its assertion does
	id, short := r.held(t, alice, runnerWith(runnerOrgBody("acme"), "ttl", "1h"))
	row, err := store.GetRunnerCredential(tctx(), r.db, id)
	if err != nil || row == nil {
		t.Fatalf("row %s: %v", id, err)
	}
	row.Expires = clock.Add(-time.Second).UTC().Format(time.RFC3339)
	if err := row.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if status, got := r.exchange(t, short, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "the credential is expired" {
		t.Errorf("a credential whose row has expired: %d %v", status, got)
	}
}

// The credential is a secret of the form body: in a URL it exchanges nothing, and is read
// as no runner's credential at all.
func TestRunnerCredentialIsReadFromTheBodyOnly(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	req := formReq("POST", PathToken+"?assertion="+url.QueryEscape(credential), url.Values{"grant_type": {grantTypeAssertion}})
	resp, raw := do(t, r.app, req)
	got := decode(t, raw)
	if resp.StatusCode < 400 || got["access_token"] != nil || runnerErrorOf(got) == "" {
		t.Errorf("a credential in the query string: %d %v", resp.StatusCode, got)
	}
	if got["error_description"] == "the credential is revoked" || got["error_description"] == "the credential is unknown" {
		t.Errorf("the runner grant read a credential from a URL: %v", got)
	}
	// beside a body that carries none, the query's is still not the credential
	req = formReq("POST", PathToken+"?assertion="+url.QueryEscape(credential), url.Values{"grant_type": {grantTypeAssertion}, "assertion": {"nope"}})
	if resp, raw = do(t, r.app, req); resp.StatusCode == 200 || decode(t, raw)["access_token"] != nil {
		t.Errorf("the query's credential beat the body's: %d %s", resp.StatusCode, raw)
	}
	// and in the body it is exchanged
	if status, tok := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("the credential in the body: %d %v", status, tok)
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

	// another owner of the org ends it, through any application of the platform's own, but
	// on a recent sign-in of their own: a stolen administrator's token stops nobody's runners
	if status := r.revoke(t, r.tokenFor(t, r.console, bob, nil, 0), id); status != 401 {
		t.Fatalf("an owner of the org revoking on no recent sign-in: %d, want 401", status)
	}
	if status := r.revoke(t, r.tokenFor(t, r.console, bob, nil, nowFunc().Unix()-int64(runnerRecent/time.Second)-1), id); status != 401 {
		t.Fatalf("an owner of the org revoking on a sign-in past ten minutes: %d, want 401", status)
	}
	if status, _ := r.exchange(t, credential, nil); status != 200 {
		t.Fatalf("a refused revocation ended the credential: %d", status)
	}
	// the person who issued it ends it at any age of their sign-in: ending one's own only narrows
	mine, _ := r.held(t, alice, runnerOwnBody())
	if status := r.revoke(t, r.tokenFor(t, r.console, alice, nil, 0), mine); status != 204 {
		t.Fatalf("the issuer revoking their own on no recent sign-in: %d, want 204", status)
	}
	if status := r.revoke(t, r.bearer(t, bob), id); status != 204 {
		t.Fatalf("an owner of the org revoking: %d", status)
	}
	if status := r.revoke(t, r.bearer(t, alice), id); status != 204 {
		t.Errorf("revoking twice: %d, want 204", status)
	}
	status, got := r.exchange(t, credential, nil)
	if status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "the credential is revoked" {
		t.Errorf("a revoked credential: %d %v", status, got)
	}
	row, _ := store.GetRunnerCredential(tctx(), r.db, id)
	if row == nil || !row.Revoked || row.RevokedBy != "hanzo/bob" || row.RevokedTime == "" {
		t.Errorf("row %+v", row)
	}
	// one revocation for each credential ended, by the person who ended it; ending one that was
	// ended already writes nothing
	rows := r.audit(t, schema.ActionRunnerRevoke)
	byBob := slices.IndexFunc(rows, func(row *schema.AuditLog) bool { return row.User == "hanzo/bob" && row.Organization == "acme" })
	byAlice := slices.IndexFunc(rows, func(row *schema.AuditLog) bool { return row.User == "acme/alice" })
	if len(rows) != 2 || byBob < 0 || byAlice < 0 {
		t.Errorf("revocations on the trail: %+v", rows)
	}
	// the refusal of a known credential is on the trail beside the exchanges it followed
	refusals := 0
	rows = r.audit(t, schema.ActionRunnerExchange)
	for _, row := range rows {
		if row.StatusCode == 400 {
			refusals++
		}
	}
	if len(rows) != 3 || refusals != 1 {
		t.Errorf("exchanges on the trail: %d rows, %d refused, want the two served and the one refused", len(rows), refusals)
	}

	// a person's own credential is ended by that person, or by a SuperAdmin, and by no
	// administrator of their home org
	own, _ := r.held(t, carol, runnerOwnBody())
	if status := r.revoke(t, r.bearer(t, alice), own); status != 404 {
		t.Errorf("another administrator revoking a person's own: %d, want 404", status)
	}
	if status := r.revoke(t, r.tokenFor(t, r.console, z, nil, 0), own); status != 401 {
		t.Errorf("a SuperAdmin revoking on no recent sign-in: %d, want 401", status)
	}
	if status := r.revoke(t, r.bearer(t, z), own); status != 204 {
		t.Errorf("a SuperAdmin revoking: %d, want 204", status)
	}
	other, _ := r.held(t, carol, runnerOwnBody())
	if status := r.revoke(t, r.bearer(t, carol), other); status != 204 {
		t.Errorf("the person revoking their own: %d, want 204", status)
	}
}

// IAM asks again at every exchange: whoever stopped being the person, or stopped owning the
// org, or whose sessions were voided or whose password changed since, holds nothing, and is
// told why.
func TestRunnerCredentialEndsWithItsPerson(t *testing.T) {
	const owner = "the person may no longer hold the credential for its owner"
	const gone = "the person the credential acts as is gone"
	for name, tc := range map[string]struct {
		undo func(*testing.T, *runnerRig, *schema.User)
		why  string
	}{
		"the person stopped owning the org": {func(t *testing.T, r *runnerRig, u *schema.User) {
			r.person(t, "hanzo", "ben", false, map[string]string{"acme": store.RoleOwner}) // an org keeps an owner
			if _, err := store.DeleteMembership(tctx(), r.db, u.Owner+"/"+u.Name, "acme"); err != nil {
				t.Fatal(err)
			}
		}, owner},
		"the person was demoted": {func(t *testing.T, r *runnerRig, u *schema.User) {
			row, err := store.GetMembership(tctx(), r.db, u.Owner+"/"+u.Name, "acme")
			if err != nil || row == nil {
				t.Fatalf("membership: %v", err)
			}
			row.Role = store.RoleMember
			if err := row.UpdateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
		}, owner},
		"the person was banned": {func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.IsForbidden = true })
		}, gone},
		"the person was deleted": {func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.IsDeleted = true })
		}, gone},
		"the person's sessions were voided": {func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.Epoch = nowFunc().Unix() })
		}, "the person's sessions were voided after the credential was issued"},
		"the person changed their password": {func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.LastChangePasswordTime = nowFunc().UTC().Format(time.RFC3339) })
		}, "the person changed their password after the credential was issued"},
		"the person became a machine": {func(t *testing.T, r *runnerRig, u *schema.User) {
			keep(t, r.db, u, func(row *schema.User) { row.Type = schema.ServiceAccount })
		}, gone},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunnerRig(t)
			pinClock(t)
			bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})
			_, credential := r.held(t, bob, runnerOrgBody("acme"))
			if status, tok := r.exchange(t, credential, nil); status != 200 {
				t.Fatalf("before: %d %v", status, tok)
			}
			tc.undo(t, r, bob)
			if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != tc.why {
				t.Errorf("after: %d %v, want 400 invalid_grant %q", status, got, tc.why)
			}
		})
	}

	// the control: a password changed BEFORE the credential was issued is no reason
	t.Run("a password changed before the credential was issued", func(t *testing.T) {
		r := newRunnerRig(t)
		clock := pinClock(t)
		bob := r.person(t, "hanzo", "bob", false, map[string]string{"acme": store.RoleOwner})
		keep(t, r.db, bob, func(row *schema.User) {
			row.LastChangePasswordTime = clock.Add(-time.Hour).UTC().Format(time.RFC3339)
		})
		_, credential := r.held(t, bob, runnerOrgBody("acme"))
		if status, tok := r.exchange(t, credential, nil); status != 200 {
			t.Errorf("a credential issued after the password was set: %d %v", status, tok)
		}
	})
}

// No SuperAdmin holds a runner credential, whatever row says so: an exchange refuses one
// for an org they own, for a brand, and for themselves, though the issue endpoint refused
// to write it; and a person who held one before a rule changed holds nothing now.
func TestRunnerCredentialIsNeverASuperAdmins(t *testing.T) {
	r := newRunnerRig(t)
	z := r.person(t, "admin", "z", true, map[string]string{"acme": store.RoleOwner, "hanzo": store.RoleOwner})
	if !z.SuperAdmin() {
		t.Fatal("premise: admin/z is a SuperAdmin")
	}
	for name, tc := range map[string]struct{ kind, owner string }{
		"an org they own":       {runnerOfOrg, "acme"},
		"a brand they own":      {runnerOfOrg, "hanzo"},
		"the reserved org":      {runnerOfOrg, "admin"},
		"their own":             {runnerOfPerson, subjectOf(z)},
		"another person's own":  {runnerOfPerson, "hanzo/bob"},
		"an org that is no org": {runnerOfOrg, "Not An Org"},
	} {
		_, credential := r.plant(t, z, tc.kind, tc.owner)
		status, got := r.exchange(t, credential, nil)
		if status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "the person may no longer hold the credential for its owner" || got["access_token"] != nil {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
	// and a person who is no SuperAdmin holds no credential for a directory, which is
	// no one's tenant, though they own it
	bob := r.person(t, "hanzo", "bob", false, map[string]string{"hanzo-id": store.RoleOwner, "lux": store.RoleOwner})
	_, credential := r.plant(t, bob, runnerOfOrg, "hanzo-id")
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerWhyOf(got) != "the person may no longer hold the credential for its owner" {
		t.Errorf("a directory: %d %v", status, got)
	}
	// but one for a brand they own is exchanged: a runner is its owner's, the platform's own staff included
	_, credential = r.plant(t, bob, runnerOfOrg, "lux")
	if status, got := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("a brand org the person owns: %d %v", status, got)
	}
	// an administrator of a brand holds the brand's credential and none for themselves, though a row
	// that outlived the rule stands: it is refused at the exchange, and the brand's is not
	lena := r.person(t, "lux", "lena", true, nil)
	_, credential = r.plant(t, lena, runnerOfPerson, subjectOf(lena))
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerWhyOf(got) != "the person may no longer hold the credential for its owner" || got["access_token"] != nil {
		t.Errorf("a brand administrator's own: %d %v", status, got)
	}
	_, credential = r.plant(t, lena, runnerOfOrg, "lux")
	if status, got := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("a brand administrator's credential for the brand: %d %v", status, got)
	}
	// the control: the same planting for an org they own is exchanged
	acme := r.person(t, "hanzo", "ann", false, map[string]string{"acme": store.RoleOwner})
	_, credential = r.plant(t, acme, runnerOfOrg, "acme")
	if status, got := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("a planted credential for an org the person owns: %d %v", status, got)
	}
}

// Deleting an account removes the credentials it issued; deleting an org, the ones that act
// for it. Left behind, each would be the next holder of the name's.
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
	if status, got := r.exchange(t, credential, nil); status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != "the credential is unknown" {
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

// Nothing that merely looks like a credential is one: IAM's own typ, issuer, audience, id,
// signature and client, and a row, or it is another grant's to refuse. Each forgery is
// refused for its own reason: at the verification of the assertion, at the grant that
// reads it, or at the row.
func TestRunnerCredentialIsNotForged(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	id, credential := r.held(t, alice, runnerOrgBody("acme"))
	now := nowFunc()
	const iss = "https://hanzo.id"
	signer, err := signerFor(tctx(), r.db, r.factory, iss, origin{})
	if err != nil {
		t.Fatal(err)
	}
	assertion := func(s *Signer, issuer, audience, subject, client, typ string, until time.Duration) string {
		t.Helper()
		tok, err := s.signTyped(runnerAssertionClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: issuer, Subject: subject, Audience: jwt.ClaimStrings{audience},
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
	attacker, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := runnerSigner(tctx(), r.db, iss)
	if err != nil {
		t.Fatal(err)
	}
	// one character of the signature, well inside it, so that it cannot decode to the same bytes
	flipped := []byte(credential)
	at := len(flipped) - 10
	flipped[at] = map[bool]byte{true: 'B', false: 'A'}[flipped[at] == 'A']

	// what the verification of the assertion says of each, and what the endpoint tells
	// the holder: "" is the endpoint's refusal of a forgery that is another grant's
	for name, tc := range map[string]struct {
		raw      string
		verifies error  // nil: the assertion verifies, and the row decides
		is       string // a substring of the verification's error, when it does not
		why      string // the endpoint's description, when the runner grant answers
	}{
		"an id that has no row":    {assertion(signer, iss, iss, fresh, "hanzo-git", runnerCredentialTyp, time.Hour), nil, "", "the credential is unknown"},
		"another client":           {assertion(signer, iss, iss, id, "hanzo-cli", runnerCredentialTyp, time.Hour), nil, "", "the credential is unknown"},
		"an id that is no id":      {assertion(signer, iss, iss, "acme/alice", "hanzo-git", runnerCredentialTyp, time.Hour), errNotRunnerCredential, "", "the credential is invalid or expired"},
		"no typ":                   {assertion(signer, iss, iss, id, "hanzo-git", "", time.Hour), errNotRunnerCredential, "", ""},
		"an agent's typ":           {assertion(signer, iss, iss, id, "hanzo-git", agentAssertionTyp, time.Hour), errNotRunnerCredential, "", ""},
		"an expired assertion":     {assertion(signer, iss, iss, id, "hanzo-git", runnerCredentialTyp, -time.Hour), jwt.ErrTokenExpired, "", "the credential is invalid or expired"},
		"a signature that is not":  {string(flipped), jwt.ErrTokenSignatureInvalid, "", "the credential is invalid or expired"},
		"another issuer":           {assertion(signer, "https://evil.example", "https://evil.example", id, "hanzo-git", runnerCredentialTyp, time.Hour), jwt.ErrTokenInvalidIssuer, "", ""},
		"another audience":         {assertion(signer, iss, "https://evil.example", id, "hanzo-git", runnerCredentialTyp, time.Hour), jwt.ErrTokenInvalidIssuer, "", "the credential is invalid or expired"},
		"a key that is not ours":   {assertion(NewRSASigner(attacker, "cert-hanzo-git", iss), iss, iss, id, "hanzo-git", runnerCredentialTyp, time.Hour), jwt.ErrTokenSignatureInvalid, "", "the credential is invalid or expired"},
		"the runner key's own":     {assertion(runner, iss, iss, id, "hanzo-git", runnerCredentialTyp, time.Hour), nil, "the runner key signs runner tokens only", "the credential is invalid or expired"},
		"an access token":          {r.bearer(t, alice), errNotRunnerCredential, "", ""},
		"something that is no JWT": {"nope", jwt.ErrTokenMalformed, "", ""},
	} {
		_, client, err := verifyRunnerCredential(tctx(), r.db, tc.raw, iss)
		switch {
		case tc.is != "":
			if err == nil || !strings.Contains(err.Error(), tc.is) {
				t.Errorf("%s: verification = %v, want it to say %q", name, err, tc.is)
			}
		case tc.verifies != nil:
			if !errors.Is(err, tc.verifies) {
				t.Errorf("%s: verification = %v, want %v", name, err, tc.verifies)
			}
		case err != nil:
			t.Errorf("%s: verification = %v, want it to verify and the row to decide", name, err)
		case name == "another client" && client != "hanzo-cli":
			t.Errorf("%s: the client read is %q", name, client)
		}
		status, got := r.exchange(t, tc.raw, nil)
		if status == 200 || got["access_token"] != nil {
			t.Errorf("%s was exchanged: %d %v", name, status, got)
		}
		if tc.why != "" && (status != 400 || runnerErrorOf(got) != "invalid_grant" || runnerWhyOf(got) != tc.why) {
			t.Errorf("%s: %d %v, want 400 invalid_grant %q", name, status, got, tc.why)
		}
	}
	// the real one still is
	if status, tok := r.exchange(t, credential, nil); status != 200 {
		t.Errorf("the credential: %d %v", status, tok)
	}
}

// One person is held to so many credentials an hour and so many at once, and the 429 says
// when to ask again. A request that is refused for another reason costs the hour nothing.
func TestRunnerCredentialsAreLimited(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	body := runnerWith(runnerOrgBody("acme"), "ttl", "168h")

	for i := 0; i < 2*runnerIssuesPerPerson; i++ {
		if status, got := r.issue(t, r.bearer(t, alice), runnerWith(body, "scope", "nope")); status != 400 || runnerErrorOf(got) != "invalid_scope" {
			t.Fatalf("a refused request %d: %d %v", i, status, got)
		}
		if status, got := r.issue(t, r.bearer(t, alice), runnerWith(body, "for", "lux")); status != 403 {
			t.Fatalf("a refused org %d: %d %v", i, status, got)
		}
	}
	for i := 0; i < runnerIssuesPerPerson; i++ {
		if status, got := r.issue(t, r.bearer(t, alice), body); status != 200 {
			t.Fatalf("issue %d: %d %v", i, status, got)
		}
	}
	resp, got := r.issueResp(t, r.bearer(t, alice), body)
	if resp.StatusCode != 429 || runnerErrorOf(got) != "rate_limited" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("past the hour's limit: %d %v", resp.StatusCode, got)
	}

	// the next hour: more, up to the live ceiling
	*clock = clock.Add(runnerIssueWindow + time.Second)
	for i := runnerIssuesPerPerson; i < runnerLivePerPerson; i++ {
		if status, got := r.issue(t, r.bearer(t, alice), body); status != 200 {
			t.Fatalf("issue %d: %d %v", i, status, got)
		}
	}
	if status, got := r.issue(t, r.bearer(t, alice), body); status != 403 || runnerErrorOf(got) != "access_denied" ||
		runnerWhyOf(got) != "you hold the most runner credentials allowed; revoke one first" {
		t.Fatalf("past the live ceiling: %d %v", status, got)
	}
}
