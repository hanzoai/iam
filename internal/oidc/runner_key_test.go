// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz/edge"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The runner key: a runner's access token names a person, so it is signed under a key the
// public JWKS never carries, and verifies only where that key was read on purpose.

// publishedKids is the kids a key set document names.
func publishedKids(t *testing.T, r *runnerRig, path string) []string {
	t.Helper()
	resp, body := do(t, r.app, formReqNoBody("GET", path))
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(body, &set) != nil {
		t.Fatalf("%s = %d %s", path, resp.StatusCode, body)
	}
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// THE RUNNER KEY IS IN THE KEY SET OF THE FACTORY AND IN NO OTHER: the public JWKS, at
// every address it is served at, never names it, and its own address names it alone.
func TestTheRunnerKeyIsPublishedOnlyAtItsOwnAddress(t *testing.T) {
	r := newRunnerRig(t)
	for _, path := range []string{PathJWKS, PathJWKSJSONV1, PathJWKSRoot, PathJWKSJSON} {
		kids := publishedKids(t, r, path)
		if len(kids) == 0 {
			t.Errorf("%s names no key at all", path)
		}
		for _, kid := range kids {
			if kid == runnerKid {
				t.Errorf("%s publishes the runner key", path)
			}
		}
	}
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 1 || kids[0] != runnerKid {
		t.Errorf("%s names %v, want the runner key alone", PathRunnerKeys, kids)
	}
	cert, err := store.GetSigningCert(tctx(), r.db, runnerKid)
	if err != nil || cert == nil || !cert.Runs() {
		t.Fatalf("runner cert: %v %v", cert, err)
	}
	if Publishes(cert) {
		t.Error("the JWKS would publish the runner key")
	}
	// and it is public: no credential asks for it, and no private half is in it
	resp, body := do(t, r.app, formReqNoBody("GET", PathRunnerKeys))
	if resp.StatusCode != 200 || strings.Contains(string(body), `"d"`) || strings.Contains(string(body), "PRIVATE") {
		t.Errorf("%s = %d %s", PathRunnerKeys, resp.StatusCode, body)
	}
}

// A RUNNER'S TOKEN VERIFIES UNDER THE FACTORY'S KEY SET AND UNDER NO OTHER. The verifier
// every other service runs (hanzoai/authz/edge, which cloud's gateway runs, and which
// accepts any audience when it is asked for none) reads the public JWKS, and the runner's
// token fails there on its signature, because the key that made it is not in that set. The
// Factory's reads the runner key set and verifies it; an ordinary token does not verify
// there.
func TestARunnerTokenVerifiesOnlyWhereTheRunnerKeyIsRead(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	access := tok["access_token"].(string)
	ordinary := r.bearer(t, alice)

	srv := proxy(t, r.app, "")
	public := srv.URL + PathJWKS
	runner := srv.URL + PathRunnerKeys
	issuers := []string{"https://hanzo.id"}

	for name, audiences := range map[string][]string{
		"cloud's, naming no audience": nil,
		"one naming the Factory":      {"hanzo-git"},
		"one naming a console":        {"hanzo-console"},
	} {
		if c, err := edge.NewVerifier(public, issuers, audiences, time.Minute).VerifyRaw(access); err == nil {
			t.Errorf("%s reading the public JWKS accepts a runner's token as %q", name, c.Subject)
		}
	}
	c, err := edge.NewVerifier(runner, issuers, []string{"hanzo-git"}, time.Minute).VerifyRaw(access)
	if err != nil {
		t.Fatalf("the Factory's verifier, reading the runner key set, refuses the runner's token: %v", err)
	}
	if c.Subject != subjectOf(alice) || c.Home() != "acme" || c.Scope != "runner" {
		t.Errorf("the Factory reads subject %q, home %q, scope %q", c.Subject, c.Home(), c.Scope)
	}
	if _, err := edge.NewVerifier(public, issuers, nil, time.Minute).VerifyRaw(ordinary); err != nil {
		t.Fatalf("the public JWKS no longer verifies an ordinary token: %v", err)
	}
	if c, err := edge.NewVerifier(runner, issuers, nil, time.Minute).VerifyRaw(ordinary); err == nil {
		t.Errorf("the runner key set verifies an ordinary token as %q", c.Subject)
	}
}

// THE RUNNER KEY SIGNS A RUNNER'S TOKEN AND NOTHING ELSE, and nothing else signs one, on
// the signing side and on the verifying side, so a token that crosses is no token here.
func TestTheRunnerKeySignsOnlyARunnersToken(t *testing.T) {
	r := newRunnerRig(t)
	const iss = "https://hanzo.id"
	alice := r.person(t, "acme", "alice", true, nil)

	// it keys no session cookie, and no application signs with it
	if cert, err := store.PlatformSigningCert(tctx(), r.db); err != nil || cert == nil || cert.Name == runnerKid {
		t.Fatalf("PlatformSigningCert = %v, %v: the session key must not be the runner key", cert, err)
	}
	rogue := seedApp(t, r.db, appOpts{clientID: "rogue", secret: "rogue-secret", grants: []string{"client_credentials"}})
	rogue.Cert = runnerKid
	if err := rogue.UpdateCtx(tctx()); err != nil {
		t.Fatal(err)
	}
	if _, err := signerFor(tctx(), r.db, rogue, iss, origin{}); err == nil || !strings.Contains(err.Error(), "runner key") {
		t.Errorf("an application naming the runner key was given a signer: %v", err)
	}
	if resp, body := postToken(t, r.app, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"rogue"}, "client_secret": {"rogue-secret"},
	}); resp.StatusCode == 200 {
		t.Errorf("an application signed with the runner key: %v", body)
	}

	rs, err := runnerSigner(tctx(), r.db, iss)
	if err != nil {
		t.Fatal(err)
	}
	ord, err := signerFor(tctx(), r.db, r.factory, iss, origin{})
	if err != nil {
		t.Fatal(err)
	}
	id := identityOf(tctx(), r.db, alice)
	aud := jwt.ClaimStrings{"hanzo-git"}

	// the runner key signs an ordinary token only past signClaims, and then no verifier here takes it
	plain, err := rs.claims(id, "hanzo", aud, "hanzo-git", "openid", "access-token", time.Hour, nowFunc())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.signClaims(plain); err == nil {
		t.Error("the runner key signed an ordinary token")
	}
	forged, err := rs.signTyped(plain, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyToken(tctx(), r.db, forged); err == nil || !strings.Contains(err.Error(), "the runner key signs runner tokens only") {
		t.Errorf("an ordinary token under the runner key verifies: %v", err)
	}
	// a runner's token under an ordinary key, marker and all, is none either
	marked, err := ord.claims(id, "hanzo", aud, "hanzo-git", runnerScope, "access-token", time.Hour, nowFunc())
	if err != nil {
		t.Fatal(err)
	}
	marked.Runner = &RunnerMarker{For: "acme", Kind: runnerOfOrg, ID: "rcr_" + strings.Repeat("a", 26)}
	if _, err := ord.signClaims(marked); err == nil {
		t.Error("an ordinary key signed a runner's token")
	}
	forged, err = ord.signTyped(marked, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyToken(tctx(), r.db, forged); err == nil || !strings.Contains(err.Error(), "the runner key signs runner tokens only") {
		t.Errorf("a runner's token under an ordinary key verifies: %v", err)
	}
	// a runner's token under the runner key is the one that does
	good, err := rs.signClaims(marked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyToken(tctx(), r.db, good); err != nil {
		t.Errorf("a runner's token under the runner key does not verify: %v", err)
	}
}

// A MISSING RUNNER KEY TAKES DOWN RUNNERS' TOKENS, NEVER IDENTITY, NOR THE CREDENTIALS. With
// runner credentials listed and no key mounted, a person signs in, a credential is issued
// and kept, and the exchange answers 503 "runner key not mounted"; mount a key and the same
// credential is exchanged. The key address serves the key its row declares whether or not this
// process mounts the key, so every replica serves one set, and answers 503 only when no runner
// key is declared. Nothing is signed under a published key.
func TestNoRunnerKeyMountedTakesDownRunnersOnly(t *testing.T) {
	r := newRunnerRig(t)
	alice := r.person(t, "acme", "alice", true, nil)
	bob := r.person(t, "hanzo", "bob", false, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	if err := RunnerReady(tctx(), r.db); err != nil {
		t.Fatalf("readiness with the key mounted = %v", err)
	}
	keyring.Forget(runnerKid)

	if err := RunnerReady(tctx(), r.db); err == nil || !strings.Contains(err.Error(), runnerKid) {
		t.Fatalf("readiness = %v, want it to name %s", err, runnerKid)
	}
	// identity serves: a person signs in, and a credential is still issued
	if resp, tok := postToken(t, r.app, url.Values{
		"grant_type": {"password"}, "client_id": {"hanzo-web"}, "client_secret": {"s3cret"},
		"username": {"bob@hanzo.test"}, "password": {"pw"}, "scope": {"openid"},
	}); resp.StatusCode != 200 || tok["access_token"] == nil {
		t.Fatalf("sign-in with the runner key down = %d %v", resp.StatusCode, tok)
	}
	if status, got := r.issue(t, r.bearer(t, bob), runnerOwnBody()); status != 200 {
		t.Fatalf("issuing with the runner key down: %d %v", status, got)
	}
	// the exchange says why not; the key address serves the key the row declares
	if status, got := r.exchange(t, credential, nil); status != 503 || runnerErrorOf(got) != "temporarily_unavailable" || runnerWhyOf(got) != runnerKeyNotMounted {
		t.Fatalf("exchange with no key = %d %v, want 503 %q", status, got, runnerKeyNotMounted)
	}
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 1 || kids[0] != runnerKid {
		t.Fatalf("the key address with the key declared and not mounted: %v, want [%s]", kids, runnerKid)
	}
	// nothing was signed under a published key
	for _, kid := range publishedKids(t, r, PathJWKS) {
		if kid == runnerKid {
			t.Error("the JWKS publishes the runner key")
		}
	}
	// the key mounted again is the credential's way back: it was not spent
	keyring.Set(runnerKid, r.keyPEM)
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange with the key mounted again: %d %v", status, tok)
	}
	r.claims(t, tok["access_token"])

	// no runner key declared: the key address says so
	removeRunnerCert(t, r.db, runnerKid)
	resp, body := do(t, r.app, formReqNoBody("GET", PathRunnerKeys))
	if got := decode(t, body); resp.StatusCode != 503 || runnerWhyOf(got) != runnerKeyNotMounted {
		t.Fatalf("the key address with no key declared = %d %v", resp.StatusCode, got)
	}

	// runner credentials off: no list, no readiness question
	t.Setenv(envRunnerApps, "")
	if err := RunnerReady(tctx(), r.db); err != nil {
		t.Errorf("readiness with runner credentials off = %v", err)
	}
}

// A ROTATION ENDS THE ACCESS TOKENS THE OLD KEY SIGNED AND NO CREDENTIAL, AND SIGNS UNDER A NEW KEY
// ONLY ONCE IT HAS BEEN PUBLISHED LONG ENOUGH TO HAVE BEEN READ. A new key is declared beside the old:
// both are in the key set at once, and the old one keeps signing until the new one has been
// published for runnerKeyAge. The old one removed, what it signed no longer verifies, and the
// credential, signed under no runner key, is exchanged for a token under the new one.
func TestRunnerKeyRotationEndsTokensAndNotCredentials(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	signedBy := func() (kid, access string) {
		t.Helper()
		status, tok := r.exchange(t, credential, nil)
		if status != 200 {
			t.Fatalf("exchange: %d %v", status, tok)
		}
		access = tok["access_token"].(string)
		head, _, err := jwt.NewParser().ParseUnverified(access, &jwt.RegisteredClaims{})
		if err != nil {
			t.Fatal(err)
		}
		kid, _ = head.Header["kid"].(string)
		return kid, access
	}
	old, oldToken := signedBy()
	if old != runnerKid {
		t.Fatalf("the only key signs: kid %q, want %s", old, runnerKid)
	}

	next := "cert-runner-next"
	seedRunnerCertNamed(t, r.db, next, clock.UTC().Format(time.RFC3339))
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 2 {
		t.Fatalf("the key set after the new key: %v", kids)
	}
	// published at once, signed with only when it has aged
	last := oldToken
	for _, wait := range []time.Duration{time.Minute, runnerKeyAge - time.Minute - time.Second} {
		*clock = clock.Add(wait)
		kid, access := signedBy()
		if kid != runnerKid {
			t.Fatalf("the new key signed before it had been published for %v: kid %q", runnerKeyAge, kid)
		}
		last = access
	}
	*clock = clock.Add(time.Second)
	if kid, _ := signedBy(); kid != next {
		t.Fatalf("the new key has been published for %v and does not sign: kid %q", runnerKeyAge, kid)
	}
	if _, err := verifyToken(tctx(), r.db, last); err != nil {
		t.Errorf("the old key no longer verifies what it signed while it is mounted: %v", err)
	}

	// the old key removed, its row and its PEM: its tokens end, the credential does not
	removeRunnerCert(t, r.db, runnerKid)
	if _, err := verifyToken(tctx(), r.db, last); err == nil {
		t.Error("a token of the removed runner key still verifies")
	}
	if kid, _ := signedBy(); kid != next {
		t.Errorf("the credential after the old key was removed: kid %q", kid)
	}
}

// WHICH KEY SIGNS is one rule: the newest of those published for runnerKeyAge, and none when no key
// has been.
func TestWhichRunnerKeySigns(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	key := func(name string, age time.Duration) *schema.Cert {
		c := &schema.Cert{PrivateKey: "pem"}
		c.Name, c.CreatedTime = name, now.Add(-age).Format(time.RFC3339)
		return c
	}
	keyless := key("keyless", 48*time.Hour)
	keyless.PrivateKey = ""
	odd := key("odd", 0)
	odd.CreatedTime = "yesterday"
	for name, tc := range map[string]struct {
		certs []*schema.Cert
		want  string
	}{
		"none":                              {nil, ""},
		"none holds a key":                  {[]*schema.Cert{keyless}, ""},
		"one, new":                          {[]*schema.Cert{key("a", time.Second)}, ""},
		"one, a second short of the age":    {[]*schema.Cert{key("a", runnerKeyAge-time.Second)}, ""},
		"one, at the age":                   {[]*schema.Cert{key("a", runnerKeyAge)}, "a"},
		"one, aged":                         {[]*schema.Cert{key("a", 48*time.Hour)}, "a"},
		"an aged one and a new one":         {[]*schema.Cert{key("a", 48*time.Hour), key("b", time.Minute)}, "a"},
		"a new one and an aged one":         {[]*schema.Cert{key("b", time.Minute), key("a", 48*time.Hour)}, "a"},
		"two aged ones":                     {[]*schema.Cert{key("a", 48*time.Hour), key("b", 24*time.Hour)}, "b"},
		"the new key at the age":            {[]*schema.Cert{key("a", 48*time.Hour), key("b", runnerKeyAge)}, "b"},
		"the new key a second short of it":  {[]*schema.Cert{key("a", 48*time.Hour), key("b", runnerKeyAge-time.Second)}, "a"},
		"two new ones":                      {[]*schema.Cert{key("b", time.Minute), key("a", runnerKeyAge/2)}, ""},
		"a keyless aged one and a new one":  {[]*schema.Cert{keyless, key("b", time.Minute)}, ""},
		"one that has no date":              {[]*schema.Cert{odd}, ""},
		"one that has no date, and an aged": {[]*schema.Cert{odd, key("a", 48*time.Hour)}, "a"},
		"one that has no date, and a new":   {[]*schema.Cert{odd, key("b", time.Minute)}, ""},
		"two of one age, the name decides":  {[]*schema.Cert{key("a", 48*time.Hour), key("b", 48*time.Hour)}, "b"},
		"the same in the other order":       {[]*schema.Cert{key("b", 48*time.Hour), key("a", 48*time.Hour)}, "b"},
	} {
		got := signingRunnerCert(tc.certs, now)
		switch {
		case tc.want == "" && got != nil:
			t.Errorf("%s: %s signs", name, got.Name)
		case tc.want != "" && (got == nil || got.Name != tc.want):
			t.Errorf("%s: %v signs, want %s", name, got, tc.want)
		}
	}
}

// A RUNNER KEY PUBLISHED TOO RECENTLY SIGNS NOTHING, THE FIRST ONE INCLUDED. The Factory trusts a key set it
// holds for 5 minutes and one it cannot read for 5 more, so a key signs only after fifteen minutes of being
// published; with no key that old the exchange says so, 503, and signs under no other key. The key is in the
// key set from the moment it is declared, and signs on the minute it has aged.
func TestARunnerKeyPublishedTooRecentlySignsNothing(t *testing.T) {
	if runnerKeyAge < 15*time.Minute {
		t.Fatalf("runnerKeyAge is %v: the Factory trusts a runner key set for 10 minutes and IAM must wait longer", runnerKeyAge)
	}
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))

	// the aged key is gone and a new one is declared now
	removeRunnerCert(t, r.db, runnerKid)
	next := "cert-runner-next"
	seedRunnerCertNamed(t, r.db, next, clock.UTC().Format(time.RFC3339))
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 1 || kids[0] != next {
		t.Fatalf("the key set after the new key is declared: %v", kids)
	}
	for _, wait := range []time.Duration{0, runnerKeyAge - time.Second} {
		*clock = clock.Add(wait)
		status, got := r.exchange(t, credential, nil)
		if status != 503 || runnerErrorOf(got) != "temporarily_unavailable" || runnerWhyOf(got) != runnerKeyAging || got["access_token"] != nil {
			t.Fatalf("exchange with a key not yet published for %v, at %v: %d %v", runnerKeyAge, wait, status, got)
		}
	}
	*clock = clock.Add(time.Second)
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange with the key published for %v: %d %v", runnerKeyAge, status, tok)
	}
	head, _, err := jwt.NewParser().ParseUnverified(tok["access_token"].(string), &jwt.RegisteredClaims{})
	if err != nil || head.Header["kid"] != next {
		t.Errorf("the token is signed under %v (%v), want %s", head.Header["kid"], err, next)
	}
}

// THE RUNNER KEY SET IS NEVER CACHED: a key declared is read from it the first time a reader asks, and
// a reader that holds it for a while is the reader's doing and not IAM's.
func TestTheRunnerKeySetIsServedUncached(t *testing.T) {
	r := newRunnerRig(t)
	resp, _ := do(t, r.app, formReqNoBody("GET", PathRunnerKeys))
	if got := resp.Header.Get("Cache-Control"); resp.StatusCode != 200 || got != "no-store" {
		t.Errorf("%s = %d, Cache-Control %q, want 200 no-store", PathRunnerKeys, resp.StatusCode, got)
	}
}

// A RUNNER KEY THE FACTORY CANNOT READ IS SAID AT BOOT AND SIGNS NOTHING. The Factory's verifier reads
// RSA and EC keys; a runner key of another type (ML-DSA) would sign tokens no reader accepts, so it is
// named when IAM starts, is never the key that signs, and is not in the key set.
func TestARunnerKeyOfATypeTheFactoryCannotReadIsRefused(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	if err := RunnerReady(tctx(), r.db); err != nil {
		t.Fatalf("readiness with an RSA key = %v", err)
	}

	pq := orm.New[schema.Cert](r.db)
	pq.Owner, pq.Name, pq.Scope, pq.Type, pq.CryptoAlgorithm = "admin", "cert-runner-pq", schema.CertRunner, "x509", "ML-DSA-65"
	pq.CreatedTime = clock.Add(-48 * time.Hour).UTC().Format(time.RFC3339) // aged, and newer than the RSA key
	keyring.Set(pq.Name, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	t.Cleanup(func() { keyring.Forget("cert-runner-pq") })
	pq.SetId("admin/" + pq.Name)
	if err := pq.CreateCtx(tctx()); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := RunnerReady(tctx(), r.db); err == nil || !strings.Contains(err.Error(), "cert-runner-pq") || !strings.Contains(err.Error(), "RSA and EC") {
		t.Fatalf("readiness = %v, want it to name cert-runner-pq and say RSA and EC", err)
	}
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 1 || kids[0] != runnerKid {
		t.Errorf("the key set names %v, want the RSA key alone", kids)
	}
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	head, _, err := jwt.NewParser().ParseUnverified(tok["access_token"].(string), &jwt.RegisteredClaims{})
	if err != nil || head.Header["kid"] != runnerKid {
		t.Errorf("the token is signed under %v (%v), want %s", head.Header["kid"], err, runnerKid)
	}
}

// A RUNNER CERT THAT IS NO RUNNER KEY IS SAID AT BOOT AND IS NEITHER PUBLISHED NOR SIGNED WITH. One that
// declares no certificate has nothing to publish from, and a mounted key could be swapped under it unseen;
// one with no creation time, or one that is no time, has nothing to age from, so it would never sign. Both
// are named when IAM starts, so a deployment that seeds its key one of these ways learns why runners fail.
func TestARunnerCertThatIsNoRunnerKeyIsSaidAndSignsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*schema.Cert)
		want string
	}{
		"no certificate":                  {func(c *schema.Cert) { c.Certificate = "" }, "no certificate"},
		"no creation time":                {func(c *schema.Cert) { c.CreatedTime = "" }, "creation time"},
		"a creation time that is no time": {func(c *schema.Cert) { c.CreatedTime = "yesterday" }, "creation time"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunnerRig(t)
			alice := r.person(t, "acme", "alice", true, nil)
			_, credential := r.held(t, alice, runnerOrgBody("acme"))
			if err := RunnerReady(tctx(), r.db); err != nil {
				t.Fatalf("readiness with the aged key = %v", err)
			}

			// the aged key gives way to one declared the way a seed or an operator declares it
			keyring.Forget(runnerKid)
			bad := "cert-runner-next"
			seedRunnerCertWith(t, r.db, bad, "2020-01-01T00:00:00Z", tc.edit)

			if err := RunnerReady(tctx(), r.db); err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("readiness = %v, want it to name %s and say %q", err, bad, tc.want)
			}
			for _, kid := range publishedKids(t, r, PathRunnerKeys) {
				if kid == bad {
					t.Errorf("the key set publishes %s", bad)
				}
			}
			status, got := r.exchange(t, credential, nil)
			if status != 503 || got["access_token"] != nil {
				t.Errorf("exchange with no runner key but %s: %d %v", bad, status, got)
			}
		})
	}
}
