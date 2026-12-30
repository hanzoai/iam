// SPDX-License-Identifier: MIT OR Apache-2.0
package oidc

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/iam/pkg/schema"
)

func TestReleaseScopeExactMembership(t *testing.T) {
	const sub = "hanzo/hanzo-cloud-puller"
	org := &schema.Membership{User: sub, Org: "hanzo", Role: "member"}
	if !releaseMembership(sub, []*schema.Membership{org}) {
		t.Fatal("member refused")
	}
	for _, rows := range [][]*schema.Membership{
		nil, {nil}, {org, org}, {{User: sub, Org: "hanzo", Role: "admin"}}, {{User: sub, Org: "hanzo", Role: "member", Workspace: "one"}}, {{User: sub, Org: "hanzo", Role: "member", Workspace: "one", Project: "child"}}, {{User: sub, Org: "other", Role: "member"}}, {{User: "other", Org: "hanzo", Role: "member"}},
	} {
		if releaseMembership(sub, rows) {
			t.Fatal("unrelated, scoped or ambiguous membership accepted")
		}
	}
}

func TestReleaseScopeDirection(t *testing.T) {
	const pin = "https://pq-cluster.example"
	const audience = "https://hanzo.id"
	t.Setenv(releaseIssuerEnv, pin)
	k := &cluster{iss: pin, exactIssuer: true}
	for _, tc := range []struct{ app, scope, target string }{
		{"hanzo-cloud-puller", cloudPullScope, "https://oci.hanzo.ai"}, {"hanzo-git", submitScope, "hanzo-cloud"}, {"hanzo-git", statusScope, "hanzo-cloud"}, {"hanzo-cloud", sourceScope, "hanzo-git"},
	} {
		a := &schema.Application{Name: tc.app, Owner: "hanzo", Organization: "hanzo", Scopes: []*schema.ScopeItem{{Name: tc.scope}}}
		c := assertionClaims{verifiedAlgorithm: algMLDSA65, RegisteredClaims: jwt.RegisteredClaims{Issuer: pin, Audience: jwt.ClaimStrings{audience}}}
		accept := func() bool { return releaseWorkload(a, tc.scope, tc.target, audience, &c, k, true) }
		if !protectedRelease(a, tc.scope) || !accept() {
			t.Fatalf("valid %s refused", tc.scope)
		}
		if releaseWorkload(a, tc.scope, "other", audience, &c, k, true) || releaseWorkload(a, tc.scope, tc.target, audience, &c, k, false) || releaseWorkload(a, tc.scope+" read:package", tc.target, audience, &c, k, true) {
			t.Fatal("wrong audience, member or scope")
		}
		c.verifiedAlgorithm = "RS256"
		if accept() {
			t.Fatal("classical assertion accepted")
		}
		c.verifiedAlgorithm = algMLDSA65
		c.Audience = append(c.Audience, "other")
		if accept() {
			t.Fatal("multiple audiences accepted")
		}
		c.Audience = c.Audience[:1]
		a.OrgChoiceMode = "create"
		if accept() {
			t.Fatal("multi-org application accepted")
		}
		a.OrgChoiceMode = ""
		a.Owner = "admin"
		if accept() {
			t.Fatal("wrong owner accepted")
		}
		a.Owner = "hanzo"
		if tc.scope == cloudPullScope {
			a.ClientSecret = "not-empty"
			if accept() {
				t.Fatal("puller with client secret accepted")
			}
			a.ClientSecret = ""
			a.Scopes = append(a.Scopes, &schema.ScopeItem{Name: "read:package"})
			if accept() {
				t.Fatal("multi-scope puller accepted")
			}
		} else if protectedRelease(a, "read:package") {
			t.Fatal("unrelated workload changed")
		}
	}
}
