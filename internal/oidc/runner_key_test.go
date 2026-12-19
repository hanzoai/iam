// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz/edge"

	"hanzo.ai/iam/internal/keyring"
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
// and kept, and the exchange and the key address answer 503 "runner key not mounted"; mount
// a key and the same credential is exchanged. Nothing is signed under a published key.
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
	// the exchange and the key address say why not
	if status, got := r.exchange(t, credential, nil); status != 503 || runnerErrorOf(got) != "temporarily_unavailable" || runnerWhyOf(got) != runnerKeyNotMounted {
		t.Fatalf("exchange with no key = %d %v, want 503 %q", status, got, runnerKeyNotMounted)
	}
	resp, body := do(t, r.app, formReqNoBody("GET", PathRunnerKeys))
	if got := decode(t, body); resp.StatusCode != 503 || runnerWhyOf(got) != runnerKeyNotMounted {
		t.Fatalf("the key address with no key = %d %v", resp.StatusCode, got)
	}
	// nothing was signed under a published key
	for _, kid := range publishedKids(t, r, PathJWKS) {
		if kid == runnerKid {
			t.Error("the JWKS publishes the runner key")
		}
	}
	// a key mounted again is the credential's way back: it was not spent
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyring.Set(runnerKid, rsaKeyToPEM(t, k))
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange with the key mounted again: %d %v", status, tok)
	}
	r.claims(t, tok["access_token"])

	// runner credentials off: no list, no readiness question
	t.Setenv(envRunnerApps, "")
	if err := RunnerReady(tctx(), r.db); err != nil {
		t.Errorf("readiness with runner credentials off = %v", err)
	}
}

// A ROTATION ENDS THE ACCESS TOKENS THE OLD KEY SIGNED AND NO CREDENTIAL. A new key is
// declared beside the old: the newest signs, both are in the key set. The old one removed,
// what it signed no longer verifies, and the credential, signed under no runner key, is
// exchanged for a token under the new one.
func TestRunnerKeyRotationEndsTokensAndNotCredentials(t *testing.T) {
	r := newRunnerRig(t)
	clock := runnerPinSecond(t)
	alice := r.person(t, "acme", "alice", true, nil)
	_, credential := r.held(t, alice, runnerOrgBody("acme"))
	status, tok := r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
	old := tok["access_token"].(string)

	next := "cert-runner-next"
	seedRunnerCertNamed(t, r.db, next, clock.Add(time.Hour).UTC().Format(time.RFC3339))
	*clock = clock.Add(time.Minute)
	if kids := publishedKids(t, r, PathRunnerKeys); len(kids) != 2 {
		t.Fatalf("the key set after the new key: %v", kids)
	}
	if _, err := verifyToken(tctx(), r.db, old); err != nil {
		t.Errorf("the old key no longer verifies what it signed while it is mounted: %v", err)
	}
	status, tok = r.exchange(t, credential, nil)
	if status != 200 {
		t.Fatalf("exchange after the new key: %d %v", status, tok)
	}
	head, _, err := jwt.NewParser().ParseUnverified(tok["access_token"].(string), &jwt.RegisteredClaims{})
	if err != nil {
		t.Fatal(err)
	}
	if head.Header["kid"] != next {
		t.Fatalf("the newest key signs: kid %v, want %s", head.Header["kid"], next)
	}

	// the old key removed: its tokens end, the credential does not
	keyring.Forget(runnerKid)
	if _, err := verifyToken(tctx(), r.db, old); err == nil {
		t.Error("a token of the removed runner key still verifies")
	}
	if status, tok = r.exchange(t, credential, nil); status != 200 {
		t.Errorf("the credential after the old key was removed: %d %v", status, tok)
	}
}
