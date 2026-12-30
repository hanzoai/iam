// SPDX-License-Identifier: MIT OR Apache-2.0
package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/orm"
	"lux.network/crypto/pq/mldsa/mldsa65"
)

// Test the actual IAM workload grant against a local synthetic cluster and
// a secretless, separately owned application. There is no deployment here.
func TestReleaseScopeDedicatedCloudWorkload(t *testing.T) {
	const (
		scope    = "oci:pull:hanzo-inc/cloud"
		account  = "pull-system:cloud-puller"
		client   = "hanzo-cloud-puller"
		resource = "https://oci.hanzo.ai"
	)
	app, db := newServer(t)
	a := orm.New[schema.Application](db)
	a.Owner, a.Organization = "hanzo", "hanzo"
	a.Name, a.ClientId = client, client
	a.Cert = "cloud-fixture"
	a.ExpireInHours = 1
	seedMLDSACert(t, db, a.Cert)
	a.GrantTypes = []string{"client_credentials", grantTypeAssertion}
	a.Scopes = []*schema.ScopeItem{{Name: scope}}
	a.SetId(a.GetId())
	if err := a.CreateCtx(t.Context()); err != nil {
		t.Fatal(err)
	}
	seedMembership(t, db, a.GetId(), "hanzo", "member")
	c := newCluster(t, "ignored")
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.keys = []map[string]any{{"kty": "MLDSA", "alg": algMLDSA65, "use": "sig", "kid": "cluster-pq", "x": base64.RawURLEncoding.EncodeToString(pub.Bytes())}}
	c.mu.Unlock()
	c.trust(t, map[string]string{account: "hanzo"})
	// Both issuers legitimately support ordinary workload exchange. Give
	// them the same test public key so only the issuer pin distinguishes them.
	const second = "https://other-cluster.example"
	clusterConfig := map[string]string{"jwks_uri": c.jwks, "ca_file": c.ca}
	cfg, err := json.Marshal(map[string]any{c.iss: clusterConfig, second: clusterConfig})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envClusters, string(cfg))
	signedIssuer := c.iss
	exchange := func(sa, aud string) (int, map[string]any) {
		now := nowFunc()
		tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.RegisteredClaims{Issuer: signedIssuer, Subject: "system:serviceaccount:" + sa, Audience: jwt.ClaimStrings{aud}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute))})
		tok.Header["kid"] = "cluster-pq"
		signed, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return present(t, app, signed, url.Values{"resource": {resource}, "scope": {scope}})
	}
	for _, pin := range []string{"", second, c.iss + "/", audience(), "*"} {
		t.Setenv(releaseIssuerEnv, pin)
		if status, r := exchange(account, audience()); status != 403 || r["access_token"] != nil {
			t.Fatalf("missing or mismatched issuer pin status %d", status)
		}
	}
	t.Setenv(releaseIssuerEnv, c.iss)
	for _, wrong := range []string{second, c.iss + "/"} {
		signedIssuer = wrong
		if status, r := exchange(account, audience()); status != 403 || r["access_token"] != nil {
			t.Fatalf("wrong issuer accepted or not recognized as trusted: %d", status)
		}
	}
	signedIssuer = c.iss
	for _, tc := range []struct{ sa, aud string }{{"hanzo:cloud", audience()}, {"other:cloud-puller", audience()}, {account, resource}} {
		if status, r := exchange(tc.sa, tc.aud); status < 400 || status >= 500 || r["access_token"] != nil {
			t.Fatalf("unbound service account or wrong audience: %d", status)
		}
	}
	resp, body := postToken(t, app, url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "scope": {scope}, "resource": {resource}})
	if resp.StatusCode < 400 || resp.StatusCode >= 500 || body["access_token"] != nil {
		t.Fatalf("a secretless client authenticated without a workload: %d", resp.StatusCode)
	}
	status, r := exchange(account, audience())
	if status != 200 || r["refresh_token"] != nil {
		t.Fatalf("workload status %d", status)
	}
	raw, _ := r["access_token"].(string)
	claims, err := verifyToken(t.Context(), db, raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "hanzo/hanzo-cloud-puller" || claims.Owner != "hanzo" || claims.Organization != "hanzo" || claims.Type != schema.Program || claims.Azp != client || claims.Scope != scope || len(claims.Audience) != 1 || claims.Audience[0] != resource || len(claims.Orgs) != 1 || claims.Orgs[0].Org != "hanzo" || claims.Orgs[0].Role != "member" || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 5*time.Minute {
		t.Fatal("unexpected workload identity, membership, resource, scope or lifetime")
	}
}
