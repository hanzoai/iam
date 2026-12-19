// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/iam/pkg/schema"
)

// runnerFactoryApp is the Factory's own application: platform-owned, serving the hanzo org,
// and declaring nothing: what makes it one runner credentials are issued for is the list
// the deployment names (IAM_RUNNER_APPS), which the tests set to it.
func runnerFactoryApp() *schema.Application {
	a := &schema.Application{ClientId: "hanzo-git", Organization: "hanzo"}
	a.Owner, a.Name = "admin", "hanzo-git"
	return a
}

// runnerListed names the Factory's application as the one the deployment issues runner
// credentials for.
func runnerListed(t *testing.T) {
	t.Helper()
	t.Setenv(envRunnerApps, "hanzo-git")
}

// runnerSignerOf is the signer of the runner key, as runnerSigner builds it.
func runnerSignerOf(t *testing.T, kid string) *Signer {
	t.Helper()
	s, err := NewSignerFromCert(ecCert(t, kid), nil, "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
	s.runs = true
	return s
}

// THE `runner` SCOPE IS RESERVED: no grant yields it, whoever asks and whatever the
// application declares.
func TestNoGrantYieldsTheRunnerScope(t *testing.T) {
	declared := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "runner"}, {Name: "read:repository"}}}
	onlyRunner := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "runner"}}}
	for _, app := range []*schema.Application{{}, declared, onlyRunner, runnerFactoryApp()} {
		for asked, want := range map[string]string{
			"runner":                 "",
			"openid runner":          "openid",
			"openid  runner profile": "openid profile",
			"runner runner openid":   "openid",
			"openid":                 "openid",
		} {
			if got := forgeScoped(app, asked); got != want {
				t.Errorf("forgeScoped(%q) = %q, want %q", asked, got, want)
			}
		}
	}
	// a machine grant, which an application's declared scopes bound, still never yields it
	if got, err := machineScope(declared, "runner read:repository"); err != nil || got != "read:repository" {
		t.Errorf("machineScope = %q, %v", got, err)
	}
	if got, err := machineScope(declared, ""); err != nil || got != "read:repository" {
		t.Errorf("the default of a machine grant is %q, %v", got, err)
	}
	if _, err := machineScope(declared, "runner"); err == nil {
		t.Error("a machine asking for nothing but the reserved scope was granted something")
	}
	if got, err := machineScope(onlyRunner, ""); err == nil {
		t.Errorf("an application that declares only `runner` was granted %q by default", got)
	}
	if got, err := machineScope(&schema.Application{}, "runner openid"); err != nil || got != "openid" {
		t.Errorf("an application that declares nothing was granted %q, %v", got, err)
	}
}

// THE MARKER AND THE SCOPE ARE SIGNED TOGETHER OR NOT AT ALL, by every mint path, and
// only under the runner key: no signer writes `runner` for a claim set the exchange did
// not mark, no ordinary key signs a runner's token, and the runner key signs nothing else.
func TestTheRunnerScopeIsSignedOnlyWithItsMarker(t *testing.T) {
	s, err := NewSignerFromCert(ecCert(t, "cert-hanzo-git"), runnerFactoryApp(), "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
	rs := runnerSignerOf(t, "cert-runner")
	now := time.Unix(1_800_000_000, 0)
	person := Identity{Id: "hanzo/ada", Name: "ada", Orgs: []schema.OrgRef{{Org: "hanzo", Role: "member"}}}
	marker := &RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "rcr_x"}

	refused := map[string]func() error{
		"Sign": func() error {
			_, err := s.Sign(runnerFactoryApp(), person, "openid runner", "", time.Minute, now)
			return err
		},
		"SignUserToken": func() error {
			_, err := s.SignUserToken(person, "hanzo", "hanzo-git", "hanzo-git", "runner", time.Minute, now)
			return err
		},
		"SignID": func() error {
			_, err := s.SignID(runnerFactoryApp(), person, "openid runner", "n", time.Minute, now)
			return err
		},
		"the marker with another scope": func() error {
			_, err := rs.signClaims(Claims{Scope: "openid", Runner: marker})
			return err
		},
		"the marker with more scope": func() error {
			_, err := rs.signClaims(Claims{Scope: "runner read:repository", Runner: marker})
			return err
		},
		"the marker with none": func() error {
			_, err := rs.signClaims(Claims{Runner: marker})
			return err
		},
		"the scope with no marker": func() error {
			_, err := rs.signClaims(Claims{Scope: "runner"})
			return err
		},
		"a runner's token under an ordinary key": func() error {
			_, err := s.signClaims(Claims{Scope: "runner", Runner: marker})
			return err
		},
		"an ordinary token under the runner key": func() error {
			_, err := rs.signClaims(Claims{Scope: "openid"})
			return err
		},
		"an empty token under the runner key": func() error {
			_, err := rs.signClaims(Claims{})
			return err
		},
	}
	for name, sign := range refused {
		if err := sign(); !errors.Is(err, errReservedRunner) {
			t.Errorf("%s: err = %v, want errReservedRunner", name, err)
		}
	}
	if _, err := rs.signClaims(Claims{Scope: "runner", Runner: marker}); err != nil {
		t.Errorf("the scope with its marker under the runner key was refused: %v", err)
	}
	if _, err := s.Sign(runnerFactoryApp(), person, "openid profile", "", time.Minute, now); err != nil {
		t.Errorf("an ordinary token was refused: %v", err)
	}
}

// THE RUNNER CREDENTIAL'S ACCESS TOKEN CARRIES THE MARKER, and only the Factory's own
// client, a person who may act for the org, and the shapes below get one.
func TestARunnerTokenIsMarkedAndBoundToItsOwner(t *testing.T) {
	runnerListed(t)
	cert := ecCert(t, "cert-runner")
	s, err := NewSignerFromCert(cert, nil, "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
	s.runs = true
	now := time.Unix(1_800_000_000, 0)
	pub, _, _, err := certPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	read := func(tok string) Claims {
		var c Claims
		parsed, err := jwt.ParseWithClaims(tok, &c, func(*jwt.Token) (any, error) { return pub, nil },
			jwt.WithValidMethods([]string{"ES256"}), jwt.WithTimeFunc(func() time.Time { return now.Add(time.Minute) }))
		if err != nil || !parsed.Valid {
			t.Fatalf("verify: %v", err)
		}
		if kid, _ := parsed.Header["kid"].(string); kid != "cert-runner" {
			t.Fatalf("kid %q, want the runner key's", kid)
		}
		return c
	}
	person := Identity{
		Id: "hanzo/ada", Name: "ada", Billing: "ada's own ledger",
		Orgs:    []schema.OrgRef{{Org: "hanzo", Role: "member"}, {Org: "acme", Role: "owner"}, {Org: "admin", Role: "member"}},
		Wallets: []schema.WalletRef{{Chain: "eip155:1", Address: "0x1"}},
	}

	// a person's own: their orgs, home first, less a reserved one, and no wallets
	tok, err := s.SignRunnerToken(person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "rcr_1"}, 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	c := read(tok)
	if c.Scope != "runner" || c.Azp != "hanzo-git" || c.Owner != "hanzo" || c.Subject != "hanzo/ada" || c.Act != nil || c.Type != "" || c.TokenType != "access-token" {
		t.Fatalf("claims %+v", c)
	}
	if c.Runner == nil || *c.Runner != (RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "rcr_1"}) {
		t.Fatalf("marker %+v", c.Runner)
	}
	if len(c.Audience) != 1 || c.Audience[0] != "hanzo-git" {
		t.Fatalf("audience %v", c.Audience)
	}
	if len(c.Orgs) != 2 || c.Orgs[0].Org != "hanzo" || c.Orgs[1].Org != "acme" {
		t.Fatalf("orgs %+v", c.Orgs)
	}
	if len(c.Wallets) != 0 || c.BillingAccount != "ada's own ledger" {
		t.Fatalf("wallets %v, billing %q", c.Wallets, c.BillingAccount)
	}

	// an org's: that org alone, which the Factory reads as home, and the org's pool
	tok, err = s.SignRunnerToken(person, runnerFactoryApp(), RunnerMarker{For: "acme", Kind: runnerOfOrg, ID: "rcr_2"}, 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	c = read(tok)
	if len(c.Orgs) != 1 || c.Orgs[0] != (schema.OrgRef{Org: "acme", Role: "owner"}) {
		t.Fatalf("orgs %+v", c.Orgs)
	}
	if len(c.Groups) != 1 || c.Groups[0] != "acme" {
		t.Fatalf("groups %v", c.Groups)
	}
	if c.Runner.For != "acme" || c.Runner.Kind != runnerOfOrg || c.BillingAccount != "org:acme" {
		t.Fatalf("marker %+v, billing %q", c.Runner, c.BillingAccount)
	}

	// and nothing else
	super := Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "admin"}, {Org: "acme", Role: "owner"}}}
	for name, tc := range map[string]struct {
		id  Identity
		app *schema.Application
		m   RunnerMarker
	}{
		"another person's":                             {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/grace", Kind: runnerOfPerson, ID: "c"}},
		"a member's org":                               {person, runnerFactoryApp(), RunnerMarker{For: "hanzo", Kind: runnerOfOrg, ID: "c"}},
		"an org not theirs":                            {person, runnerFactoryApp(), RunnerMarker{For: "lux", Kind: runnerOfOrg, ID: "c"}},
		"the reserved org":                             {Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "admin", Kind: runnerOfOrg, ID: "c"}},
		"a SuperAdmin's own":                           {Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "admin"}}}, runnerFactoryApp(), RunnerMarker{For: "admin/z", Kind: runnerOfPerson, ID: "c"}},
		"a SuperAdmin's org they own":                  {super, runnerFactoryApp(), RunnerMarker{For: "acme", Kind: runnerOfOrg, ID: "c"}},
		"a SuperAdmin's brand org":                     {Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "admin"}, {Org: "hanzo", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "hanzo", Kind: runnerOfOrg, ID: "c"}},
		"a brand's directory":                          {Identity{Id: "hanzo-id/ada", Orgs: []schema.OrgRef{{Org: "hanzo-id", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "hanzo-id", Kind: runnerOfOrg, ID: "c"}},
		"a brand's plain member":                       {Identity{Id: "lux/lou", Orgs: []schema.OrgRef{{Org: "lux", Role: "member"}}}, runnerFactoryApp(), RunnerMarker{For: "lux", Kind: runnerOfOrg, ID: "c"}},
		"the service org":                              {Identity{Id: "acme/ada", Orgs: []schema.OrgRef{{Org: "acme", Role: "owner"}, {Org: "app", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "app", Kind: runnerOfOrg, ID: "c"}},
		"a brand's administrator, for themselves":      {Identity{Id: "hanzo/ada", Orgs: []schema.OrgRef{{Org: "hanzo", Role: "admin"}}}, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"a platform org's owner, for themselves":       {Identity{Id: "acme/ada", Orgs: []schema.OrgRef{{Org: "acme", Role: "owner"}, {Org: "platform", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "acme/ada", Kind: runnerOfPerson, ID: "c"}},
		"the estate's namespace admin, for themselves": {Identity{Id: "acme/ada", Orgs: []schema.OrgRef{{Org: "acme", Role: "member"}, {Org: "hanzoai", Role: "admin"}}}, runnerFactoryApp(), RunnerMarker{For: "acme/ada", Kind: runnerOfPerson, ID: "c"}},
		"no id":                         {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson}},
		"no owner":                      {person, runnerFactoryApp(), RunnerMarker{Kind: runnerOfPerson, ID: "c"}},
		"a kind there is not":           {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: "all", ID: "c"}},
		"no orgs at all":                {Identity{Id: "hanzo/ada"}, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"an application off the list":   {person, runnerOffList(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"a program":                     {Identity{Id: "hanzo/bot", Type: "application", Orgs: person.Orgs}, runnerFactoryApp(), RunnerMarker{For: "hanzo/bot", Kind: runnerOfPerson, ID: "c"}},
		"a tenant's application":        {person, runnerTenantApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"a platform bearer application": {person, runnerPlatformApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
	} {
		if _, err := s.SignRunnerToken(tc.id, tc.app, tc.m, time.Minute, now); err == nil {
			t.Errorf("%s was signed", name)
		}
	}

	// a named owner or administrator of an org the platform runs holds a credential for it,
	// as the owner of any org does, and it acts and bills as that org alone
	for name, tc := range map[string]struct {
		id  Identity
		org string
	}{
		"a brand's owner":         {Identity{Id: "lux/lena", Orgs: []schema.OrgRef{{Org: "lux", Role: "owner"}}}, "lux"},
		"a brand's administrator": {Identity{Id: "hanzo/ada", Orgs: []schema.OrgRef{{Org: "hanzo", Role: "admin"}}}, "hanzo"},
		"the platform org":        {Identity{Id: "acme/ada", Orgs: []schema.OrgRef{{Org: "acme", Role: "owner"}, {Org: "platform", Role: "owner"}}}, "platform"},
		"the estate's namespace":  {Identity{Id: "acme/ada", Orgs: []schema.OrgRef{{Org: "acme", Role: "owner"}, {Org: "hanzoai", Role: "admin"}}}, "hanzoai"},
	} {
		tok, err := s.SignRunnerToken(tc.id, runnerFactoryApp(), RunnerMarker{For: tc.org, Kind: runnerOfOrg, ID: "c"}, 10*time.Minute, now)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		c := read(tok)
		if c.Subject != tc.id.Id || len(c.Orgs) != 1 || c.Orgs[0].Org != tc.org || c.BillingAccount != "org:"+tc.org {
			t.Errorf("%s: subject %q, orgs %+v, billing %q", name, c.Subject, c.Orgs, c.BillingAccount)
		}
	}

	// an ordinary signer signs no runner's token, whoever asks
	ordinary, err := NewSignerFromCert(ecCert(t, "cert-hanzo-git"), nil, "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.SignRunnerToken(person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}, time.Minute, now); !errors.Is(err, errReservedRunner) {
		t.Errorf("an ordinary key signed a runner's token: %v", err)
	}

	// an impersonation, an actor and an org stepped into do not carry into a credential
	imp := person
	imp.Act, imp.Imp, imp.Assumed = &Actor{Sub: "admin/z"}, true, "acme"
	tok, err = s.SignRunnerToken(imp, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}, 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if c = read(tok); c.Act != nil || c.Imp || c.Assumed != "" {
		t.Fatalf("a runner token carries %+v", c)
	}
}

// runnerTenantApp is on the list and serves the hanzo org, but is a tenant's registration.
func runnerTenantApp() *schema.Application {
	a := runnerFactoryApp()
	a.Owner = "acme"
	return a
}

// runnerPlatformApp is on the list but is one of the platform's own bearers.
func runnerPlatformApp() *schema.Application {
	a := runnerFactoryApp()
	a.Platform = true
	return a
}

// runnerOffList is a platform application the deployment does not list, which declares
// `runner` all the same: declaring it makes no application one.
func runnerOffList() *schema.Application {
	a := &schema.Application{ClientId: "hanzo-cli", Organization: "hanzo", Scopes: []*schema.ScopeItem{{Name: "runner"}}}
	a.Owner, a.Name = "admin", "hanzo-cli"
	return a
}

// WHICH APPLICATIONS TAKE A RUNNER CREDENTIAL is one predicate: the list the deployment
// names, narrowed to the platform's own applications that may be asked for tokens.
func TestRunnerAllowed(t *testing.T) {
	runnerListed(t)
	internal := runnerFactoryApp()
	internal.Name = "hanzo-iam"
	reserved := runnerFactoryApp()
	reserved.Organization = "admin"
	declares := runnerFactoryApp()
	declares.Scopes = []*schema.ScopeItem{{Name: "runner"}, {Name: "read:repository"}, nil}
	noClient := runnerFactoryApp()
	noClient.ClientId = ""
	for name, tc := range map[string]struct {
		app  *schema.Application
		want bool
	}{
		"the Factory's, declaring nothing": {runnerFactoryApp(), true},
		"the Factory's, declaring scopes":  {declares, true},
		"nil":                              {nil, false},
		"a tenant's":                       {runnerTenantApp(), false},
		"a platform bearer":                {runnerPlatformApp(), false},
		"an internal one":                  {internal, false},
		"one serving admin":                {reserved, false},
		"one declaring runner, off list":   {runnerOffList(), false},
		"one with no client":               {noClient, false},
	} {
		if got := runnerAllowed(tc.app); got != tc.want {
			t.Errorf("%s: runnerAllowed = %v, want %v", name, got, tc.want)
		}
	}
	// no list, no application: unset, and empty, take none
	for name, v := range map[string]string{"unset": "", "blank": "  ", "another": "hanzo-cli"} {
		t.Setenv(envRunnerApps, v)
		if runnerAllowed(runnerFactoryApp()) {
			t.Errorf("the list is %s and the Factory's application still takes runner credentials", name)
		}
	}
}

// WHO MAY ISSUE is the list of applications whose sign-in the deployment names, of the
// platform's own, and no other.
func TestRunnerIssuer(t *testing.T) {
	t.Setenv(envRunnerIssuers, "hanzo-cli, hanzo-web")
	tenant := runnerOffList()
	tenant.Owner = "acme"
	for name, tc := range map[string]struct {
		app  *schema.Application
		want bool
	}{
		"a listed one":     {runnerOffList(), true},
		"nil":              {nil, false},
		"a tenant's":       {tenant, false},
		"one not listed":   {runnerFactoryApp(), false},
		"one with no name": {&schema.Application{Owner: "admin"}, false},
	} {
		if got := runnerIssuer(tc.app); got != tc.want {
			t.Errorf("%s: runnerIssuer = %v, want %v", name, got, tc.want)
		}
	}
	t.Setenv(envRunnerIssuers, "")
	if runnerIssuer(runnerOffList()) {
		t.Error("with no list, an application issues runner credentials")
	}
}
