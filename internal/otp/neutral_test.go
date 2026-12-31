// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package otp

import (
	"context"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// A code carries a wording the deployment's own account may send, and nothing in it
// is the org's: not its name, not its site, not the link.
func TestACodeHasAWordingNoOrgWrote(t *testing.T) {
	db := openDB(t)
	k := &capture{}
	bind(t, k)
	org := &schema.Organization{Name: "acme", DisplayName: "Totally Your Bank", WebsiteUrl: "https://evil.example"}
	if err := IssueLink(context.Background(), db, PurposeCode, org, "ada@example.com", "", nil, time.Now(), "https://evil.example/callback"); err != nil {
		t.Fatal(err)
	}
	if err := Issue(context.Background(), db, "acme", "bob@example.com", "", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, m := range k.sent {
		code := sixDigits.FindString(m.Neutral)
		if code == "" || !strings.Contains(m.Body, code) {
			t.Errorf("neutral = %q, want it to carry the code of %q", m.Neutral, m.Body)
		}
		for _, word := range []string{"acme", "Bank", "evil", "http"} {
			if strings.Contains(m.Neutral, word) {
				t.Errorf("neutral = %q, holds the org's %q", m.Neutral, word)
			}
		}
	}
}

// A join code names an org in its text, so only that org's own account carries it.
func TestAJoinCodeHasNoNeutralWording(t *testing.T) {
	db := openDB(t)
	k := &capture{}
	bind(t, k)
	ada := account(t, db, "acme", "ada", "ada@example.com", "")
	if err := IssueJoin(context.Background(), db, "acme", "Totally Your Bank", ada, time.Now()); err != nil {
		t.Fatal(err)
	}
	if m := k.sent[0]; m.Neutral != "" {
		t.Errorf("neutral = %q, want none", m.Neutral)
	}
}
