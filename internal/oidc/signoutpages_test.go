package oidc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// A sign-out reaches every row that can still grant, however many the account
// holds, and leaves the ones that no longer can.
func TestASignOutEndsEveryPageAndSkipsWhatCannotGrant(t *testing.T) {
	_, db := newServer(t)
	later := time.Now().Add(time.Hour).Unix()
	add := func(name string, set func(*schema.Token)) {
		row := orm.New[schema.Token](db)
		row.Owner, row.Name, row.User, row.Application = "hanzo", name, "hanzo/alice", "conf"
		set(row)
		row.SetId("hanzo/" + name)
		if err := row.CreateCtx(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	const live = 1203
	for i := range live {
		add(fmt.Sprintf("live-%04d", i), func(r *schema.Token) {
			r.RefreshTokenHash, r.RefreshExpireIn = fmt.Sprint("h", i), later
		})
	}
	add("spent", func(r *schema.Token) {
		r.AccessTokenHash, r.ExpiresIn, r.CreatedTime = "a", 60, ""
		r.RefreshTokenHash, r.RefreshExpireIn = "b", 1
		r.CreatedAt = time.Now().Add(-time.Hour)
	})
	add("dl-run", func(r *schema.Token) { r.AccessTokenHash, r.ExpiresIn = "c", 3600 })
	add("confined", func(r *schema.Token) {
		r.AccessTokenHash, r.ExpiresIn, r.Scope = "d", 3600, schema.Inference
	})

	if err := revokeGrant(context.Background(), db, "hanzo/alice", "conf"); err != nil {
		t.Fatal(err)
	}
	rows, err := orm.TypedQuery[schema.Token](db).Filter("User=", "hanzo/alice").GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, r := range rows {
		left = append(left, r.Name)
	}
	if len(left) != 2 {
		t.Fatalf("left %d rows %v, want spent and dl-run", len(left), left[:min(len(left), 8)])
	}
}
