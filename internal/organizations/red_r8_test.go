package organizations_test

import (
	"context"
	"testing"

	"hanzo.ai/orm"

	policy "hanzo.ai/authz"
	"hanzo.ai/iam/internal/organizations"
	"hanzo.ai/iam/pkg/schema"
)

// A delete refused 409 for an unwritable provider link writes nothing, the
// tombstone included: FoundTooMany counts tombstones by Founder, so one beside
// the live org would spend the founder's cap twice for one org.
func TestRedR8_RefusedDeleteLeavesNoTombstone(t *testing.T) {
	db := freshDB(t)
	api := organizations.NewOrganizationAPI(db)
	ctx := context.Background()
	put(t, db, "widgets")
	put(t, db, "acme")
	o, err := orm.Get[schema.Organization](db, policy.AdminOrg+"/widgets")
	if err != nil {
		t.Fatal(err)
	}
	o.Founder = "admin/alice"
	if err := o.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	seedRow(t, db, "widgets/okta", func(r *schema.Provider) {
		r.Owner, r.Name, r.Type, r.ClientId = "widgets", "okta", "Okta", "victim-client"
	})
	seedRow(t, db, "acme/portal", func(r *schema.Application) {
		r.Owner, r.Name, r.Organization = "acme", "portal", "acme"
		r.Providers = []*schema.ProviderItem{{Owner: "widgets", Name: "okta", CanSignIn: true}}
	})
	app, err := orm.Get[schema.Application](db, "acme/portal")
	if err != nil {
		t.Fatal(err)
	}
	app.Scopes = []*schema.ScopeItem{{Name: "read:repository "}}
	if _, err := db.Put(ctx, app.Key(), app); err != nil {
		t.Fatal(err)
	}
	before, _ := orm.TypedQuery[schema.Tombstone](db).Filter("Founder=", "admin/alice").GetAll(ctx)
	_, err = api.Delete(ctx, &organizations.DeleteOrganizationInput{Owner: policy.AdminOrg, Name: "widgets"})
	if got := code(t, err); got != 409 {
		t.Fatalf("delete: status=%d (%v), want 409", got, err)
	}
	after, _ := orm.TypedQuery[schema.Tombstone](db).Filter("Founder=", "admin/alice").GetAll(ctx)
	if len(after) != len(before) {
		n, _ := orm.TypedQuery[schema.Organization](db).Filter("Founder=", "admin/alice").GetAll(ctx)
		t.Errorf("a refused delete wrote %d tombstone(s) beside the live org; founder alice now counts %d orgs + %d tombstones for one org", len(after)-len(before), len(n), len(after))
	}
}
