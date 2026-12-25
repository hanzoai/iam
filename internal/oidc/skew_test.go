// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/url"
	"testing"
	"time"
)

// A server whose clock is behind the signer's verifies a token the moment it is
// minted, through both verifiers: no token states an nbf, and an assertion's iat
// may be issuedAhead ahead.
func TestAFreshTokenVerifiesOnASlowerClock(t *testing.T) {
	tn := newTenant(t)
	org := tn.signIn(t)
	server, db := newServer(t)
	seedApp(t, db, appOpts{clientID: "webapp", secret: "s3cret", redirectURIs: []string{testRedirect}})
	agents := offerAgents(t, db)
	seedUserInOrg(t, db, "hanzo", "carol", "carol@hanzo.ai", "pw")
	code, resp, body := loginForCode(t, server, map[string]string{
		"organization": "hanzo", "username": "carol", "password": "pw",
		"clientId": "webapp", "redirectUri": testRedirect, "scope": "openid", "nonce": "n",
	})
	if code == "" {
		t.Fatalf("sign-in: %d %v", resp.StatusCode, body)
	}
	_, platform := exchangeCode(t, server, url.Values{
		"client_id": {"webapp"}, "client_secret": {"s3cret"}, "code": {code}, "redirect_uri": {testRedirect},
	})
	assertion, _, err := agentAssertionFor(tctx(), db, agents, agentRegPrefix+"aaaaaaaaaaaaaaaaaaaaaaaaaa", "https://hanzo.id", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	prior := nowFunc
	nowFunc = func() time.Time { return prior().Add(-2 * time.Second) }
	t.Cleanup(func() { nowFunc = prior })

	for name, raw := range map[string]any{"access": platform["access_token"], "id": platform["id_token"]} {
		c, _ := claimsOf(t, raw.(string))
		if _, ok := c["nbf"]; ok {
			t.Errorf("%s token states an nbf", name)
		}
		if _, err := parseToken(tctx(), db, raw.(string)); err != nil {
			t.Errorf("platform %s token: %v", name, err)
		}
	}
	if _, err := verifyBearer(tctx(), db, platform["access_token"].(string)); err != nil {
		t.Errorf("platform bearer: %v", err)
	}
	if _, err := verifyIssuedBearer(tctx(), tn.db, org["access_token"].(string)); err != nil {
		t.Errorf("an organization's bearer: %v", err)
	}
	if _, err := verifyAgentAssertion(tctx(), db, assertion, "https://hanzo.id"); err != nil {
		t.Errorf("assertion: %v", err)
	}
}
