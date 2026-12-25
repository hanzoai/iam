// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package sessions

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/valyala/fasthttp"

	"zap-proto.io/fiber/v3"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A request whose transport states no time began now, so an account that once
// ended its sign-ins still signs in through it.
func TestARequestWithNoTimeBeganNow(t *testing.T) {
	db := newDB(t)
	u := orm.New[schema.User](db)
	u.Owner, u.Name, u.Epoch = "hanzo", "alice", time.Now().Add(-time.Hour).Unix()
	u.SetId("hanzo/alice")
	if err := u.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	c := app.AcquireCtx(&fasthttp.RequestCtx{})
	defer app.ReleaseCtx(c)

	before := time.Now().Unix()
	since := Since(c)
	if since < before || since > time.Now().Unix() {
		t.Fatalf("since = %d, want now", since)
	}
	if err := register(context.Background(), c, db, Cookie{Owner: "hanzo", Name: "alice", Application: "app", SID: "s"}); err != nil {
		t.Fatalf("an account with an epoch: %v", err)
	}
	// The first answer stands: a void after it ends this sign-in.
	if err := db.RunInTransaction(context.Background(), func(tx orm.DB) error {
		return store.Void(context.Background(), tx, "hanzo", "alice", "", store.Act{Org: "hanzo"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := register(context.Background(), c, db, Cookie{Owner: "hanzo", Name: "alice", Application: "app", SID: "t"}); !errors.Is(err, store.ErrVoided) {
		t.Errorf("after a void: %v", err)
	}
}
