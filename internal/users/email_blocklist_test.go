// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
)

func TestCreate_RejectsDisposableEmail(t *testing.T) {
	api := New(consentTestDB(t))
	_, err := api.Create(context.Background(), &CreateInput{
		User: schema.User{
			Owner: "hanzo",
			Name:  "attacker",
			Email: "hanzo-recon-01@skidder.wtf",
		},
	})
	var he *zip.HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Fatalf("Create disposable email: err=%v, want 400", err)
	}
	if !strings.Contains(err.Error(), schema.ErrDisposableEmail.Error()) {
		t.Fatalf("Create disposable email: err=%q, want %q", err.Error(), schema.ErrDisposableEmail.Error())
	}
}

func TestUpdate_RejectsChangingEmailToDisposableButAllowsEditingLegacyRow(t *testing.T) {
	db := consentTestDB(t)
	api := New(db)
	ctx := context.Background()

	// Normal account cannot swap its email to a disposable/burner domain.
	if _, err := api.Create(ctx, &CreateInput{
		User: schema.User{Owner: "hanzo", Name: "alice", Email: "alice@hanzo.ai"},
	}); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	for _, bad := range []string{"alice@skidder.wtf", "alice@duck.com", "alice@a.b.mailinator.com"} {
		_, err := api.Update(ctx, &UpdateInput{
			Owner: "hanzo",
			Name:  "alice",
			User:  schema.User{Owner: "hanzo", Name: "alice", Email: bad},
		})
		var he *zip.HTTPError
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
			t.Errorf("Update email -> %q: err=%v, want 400", bad, err)
		}
	}

	// Pre-existing legacy account with a disposable email can still be suspended
	// or edited when its email is left unchanged.
	legacy := orm.New[schema.User](db)
	legacy.Owner = "hanzo"
	legacy.Name = "legacy-recon"
	legacy.Email = "hanzo-recon-01@skidder.wtf"
	legacy.SetId("hanzo/legacy-recon")
	if err := legacy.CreateCtx(ctx); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	updated, err := api.Update(ctx, &UpdateInput{
		Owner: "hanzo",
		Name:  "legacy-recon",
		User: schema.User{
			Owner:       "hanzo",
			Name:        "legacy-recon",
			Email:       "hanzo-recon-01@skidder.wtf",
			IsForbidden: true,
		},
	})
	if err != nil {
		t.Fatalf("suspending legacy row with unchanged email failed: %v", err)
	}
	if !updated.IsForbidden {
		t.Fatal("expected legacy row to be marked forbidden")
	}
}
