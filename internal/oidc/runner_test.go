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

// runnerFactoryApp is the Factory's own application: platform-owned, serving the hanzo org, and
// declaring `runner`, which no other application does.
func runnerFactoryApp() *schema.Application {
	a := &schema.Application{ClientId: "hanzo-git", Organization: "hanzo", Scopes: []*schema.ScopeItem{{Name: "runner"}}}
	a.Owner, a.Name = "admin", "hanzo-git"
	return a
}

// THE `runner` SCOPE IS RESERVED: no grant yields it, whoever asks and whatever the
// application declares.
func TestNoGrantYieldsTheRunnerScope(t *testing.T) {
	declared := &schema.Application{Scopes: []*schema.ScopeItem{{Name: "runner"}, {Name: "read:repository"}}}
	for _, app := range []*schema.Application{{}, declared, runnerFactoryApp()} {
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
	if got, err := machineScope(runnerFactoryApp(), ""); err == nil {
		t.Errorf("an application that declares only `runner` was granted %q by default", got)
	}
	if got, err := machineScope(&schema.Application{}, "runner openid"); err != nil || got != "openid" {
		t.Errorf("an application that declares nothing was granted %q, %v", got, err)
	}
}

// THE MARKER AND THE SCOPE ARE SIGNED TOGETHER OR NOT AT ALL, by every mint path: no
// signer writes `runner` for a claim set the exchange did not mark.
func TestTheRunnerScopeIsSignedOnlyWithItsMarker(t *testing.T) {
	s, err := NewSignerFromCert(ecCert(t, "cert-runner"), runnerFactoryApp(), "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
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
			_, err := s.signClaims(Claims{Scope: "openid", Runner: marker})
			return err
		},
		"the marker with more scope": func() error {
			_, err := s.signClaims(Claims{Scope: "runner read:repository", Runner: marker})
			return err
		},
		"the marker with none": func() error {
			_, err := s.signClaims(Claims{Runner: marker})
			return err
		},
		"the scope with no marker": func() error {
			_, err := s.signClaims(Claims{Scope: "runner"})
			return err
		},
	}
	for name, sign := range refused {
		if err := sign(); !errors.Is(err, errReservedRunner) {
			t.Errorf("%s: err = %v, want errReservedRunner", name, err)
		}
	}
	if _, err := s.signClaims(Claims{Scope: "runner", Runner: marker}); err != nil {
		t.Errorf("the scope with its marker was refused: %v", err)
	}
	if _, err := s.Sign(runnerFactoryApp(), person, "openid profile", "", time.Minute, now); err != nil {
		t.Errorf("an ordinary token was refused: %v", err)
	}
}

// THE RUNNER CREDENTIAL'S ACCESS TOKEN CARRIES THE MARKER, and only the Factory's own
// client, a person who may act for the org, and the shapes below get one.
func TestARunnerTokenIsMarkedAndBoundToItsOwner(t *testing.T) {
	cert := ecCert(t, "cert-runner")
	s, err := NewSignerFromCert(cert, runnerFactoryApp(), "https://hanzo.id")
	if err != nil {
		t.Fatal(err)
	}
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

	// a SuperAdmin who owns an org acts for that org like anyone, and the token shows
	// no trace of the admin org
	super := Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "admin"}, {Org: "acme", Role: "owner"}}}
	tok, err = s.SignRunnerToken(super, runnerFactoryApp(), RunnerMarker{For: "acme", Kind: runnerOfOrg, ID: "rcr_3"}, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("a SuperAdmin who owns acme: %v", err)
	}
	if c = read(tok); len(c.Orgs) != 1 || c.Orgs[0].Org != "acme" || len(c.Groups) != 1 || c.sudo() {
		t.Fatalf("orgs %+v, groups %v, sudo %v", c.Orgs, c.Groups, c.sudo())
	}

	// and nothing else
	for name, tc := range map[string]struct {
		id  Identity
		app *schema.Application
		m   RunnerMarker
	}{
		"another person's":       {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/grace", Kind: runnerOfPerson, ID: "c"}},
		"a member's org":         {person, runnerFactoryApp(), RunnerMarker{For: "hanzo", Kind: runnerOfOrg, ID: "c"}},
		"an org not theirs":      {person, runnerFactoryApp(), RunnerMarker{For: "lux", Kind: runnerOfOrg, ID: "c"}},
		"the reserved org":       {Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "admin", Kind: runnerOfOrg, ID: "c"}},
		"a SuperAdmin's own":     {Identity{Id: "admin/z", Orgs: []schema.OrgRef{{Org: "admin", Role: "admin"}}}, runnerFactoryApp(), RunnerMarker{For: "admin/z", Kind: runnerOfPerson, ID: "c"}},
		"a brand's directory":    {Identity{Id: "hanzo-id/ada", Orgs: []schema.OrgRef{{Org: "hanzo-id", Role: "owner"}}}, runnerFactoryApp(), RunnerMarker{For: "hanzo-id", Kind: runnerOfOrg, ID: "c"}},
		"no id":                  {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson}},
		"no owner":               {person, runnerFactoryApp(), RunnerMarker{Kind: runnerOfPerson, ID: "c"}},
		"a kind there is not":    {person, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: "all", ID: "c"}},
		"no orgs at all":         {Identity{Id: "hanzo/ada"}, runnerFactoryApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"an undeclared scope":    {person, &schema.Application{ClientId: "hanzo-cli", Organization: "hanzo"}, RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"a program":              {Identity{Id: "hanzo/bot", Type: "application", Orgs: person.Orgs}, runnerFactoryApp(), RunnerMarker{For: "hanzo/bot", Kind: runnerOfPerson, ID: "c"}},
		"a tenant's application": {person, runnerTenantApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
		"a platform bearer app":  {person, runnerPlatformApp(), RunnerMarker{For: "hanzo/ada", Kind: runnerOfPerson, ID: "c"}},
	} {
		if _, err := s.SignRunnerToken(tc.id, tc.app, tc.m, time.Minute, now); err == nil {
			t.Errorf("%s was signed", name)
		}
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

// runnerTenantApp declares `runner` and serves the hanzo org, but is a tenant's registration.
func runnerTenantApp() *schema.Application {
	a := runnerFactoryApp()
	a.Owner = "acme"
	return a
}

// runnerPlatformApp declares `runner` but is one of the platform's own bearers.
func runnerPlatformApp() *schema.Application {
	a := runnerFactoryApp()
	a.Platform = true
	return a
}

// WHICH APPLICATIONS TAKE A RUNNER CREDENTIAL is one predicate.
func TestRunnerAllowed(t *testing.T) {
	internal := runnerFactoryApp()
	internal.Name = "hanzo-iam"
	reserved := runnerFactoryApp()
	reserved.Organization = "admin"
	undeclared := runnerFactoryApp()
	undeclared.Scopes = []*schema.ScopeItem{{Name: "read:repository"}, nil}
	noClient := runnerFactoryApp()
	noClient.ClientId = ""
	for name, tc := range map[string]struct {
		app  *schema.Application
		want bool
	}{
		"the Factory's":      {runnerFactoryApp(), true},
		"nil":                {nil, false},
		"a tenant's":         {runnerTenantApp(), false},
		"a platform bearer":  {runnerPlatformApp(), false},
		"an internal one":    {internal, false},
		"one serving admin":  {reserved, false},
		"one declaring none": {undeclared, false},
		"one with no client": {noClient, false},
	} {
		if got := runnerAllowed(tc.app); got != tc.want {
			t.Errorf("%s: runnerAllowed = %v, want %v", name, got, tc.want)
		}
	}
}
