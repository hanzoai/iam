package oidc

import (
	"net/url"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A password grant's row is keyed by the application it was minted for, as a code's is:
// refresh and introspection find the application again by (Owner, Application), so a person
// whose home org is not the application's refreshes like one whose home it is. Keyed by the
// person's org, the refresh found no application, or a tenant's application of the same name.
func TestPasswordGrantRefreshesForAPersonOutsideTheApplicationsOrg(t *testing.T) {
	for name, tenantTwin := range map[string]bool{
		"no application of that name in the person's org":     false,
		"an application of that name in the person's own org": true,
	} {
		t.Run(name, func(t *testing.T) {
			app, db := newServer(t)
			seedApp(t, db, appOpts{clientID: "web", secret: "s3cret", shared: true, refreshHours: 24})
			seedApprover(t, db, "acme", "ann", "ann@acme.test", false, true)
			if tenantTwin {
				twin := orm.New[schema.Application](db)
				twin.Owner, twin.Name = "acme", "web"
				twin.ClientId, twin.ClientSecret = "acme-web", "other"
				twin.Organization = "acme"
				twin.Cert = "cert-web"
				twin.EnablePassword = true
				twin.ExpireInHours = 1
				twin.SetId("acme/web")
				if err := twin.CreateCtx(tctx()); err != nil {
					t.Fatalf("seed the person's own org's application: %v", err)
				}
			}

			resp, tok := postToken(t, app, url.Values{
				"grant_type": {"password"}, "client_id": {"web"}, "client_secret": {"s3cret"},
				"organization": {"acme"}, "username": {"ann@acme.test"}, "password": {"pw"},
				"scope": {"openid offline_access"},
			})
			access, _ := tok["access_token"].(string)
			refreshed, _ := tok["refresh_token"].(string)
			if resp.StatusCode != 200 || access == "" || refreshed == "" {
				t.Fatalf("password grant for a person of acme on a shared application: %d %v", resp.StatusCode, tok)
			}

			row, err := store.GetTokenByAccessTokenHash(tctx(), db, hashToken(access))
			if err != nil || row == nil {
				t.Fatalf("load the grant's row: %v", err)
			}
			if row.Owner != "admin" || row.Application != "web" || row.Organization != "hanzo" || row.User != "acme/ann" {
				t.Errorf("row = owner %q application %q organization %q user %q, want admin web hanzo acme/ann",
					row.Owner, row.Application, row.Organization, row.User)
			}

			// twice: the successor's row is keyed as the first was
			for i := 1; i <= 2; i++ {
				status, out := refresh(t, app, "web", refreshed, url.Values{"client_secret": {"s3cret"}})
				next, _ := out["refresh_token"].(string)
				if status != 200 || out["access_token"] == nil || next == "" || next == refreshed {
					t.Fatalf("refresh %d: %d %v, want 200 and a rotated token", i, status, out)
				}
				refreshed = next
			}
		})
	}
}
