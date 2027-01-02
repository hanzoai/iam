// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package factor

import (
	"testing"

	"hanzo.ai/iam/internal/seal"
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/pkg/schema"
)

func TestBindFollowsAMovedRow(t *testing.T) {
	u := &schema.User{Owner: "hanzo", Name: "a"}
	var err error
	if u.PasswordHash, err = seal.Seal("digest", u.Anchor(), seal.Password); err != nil {
		t.Fatal(err)
	}
	if u.TotpSecret, err = seal.Seal("secret", u.Anchor(), seal.TOTP); err != nil {
		t.Fatal(err)
	}
	from := u.Anchor()
	u.Owner = "acme"
	if err := Bind(u, from); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ value, purpose, want string }{{u.PasswordHash, seal.Password, "digest"}, {u.TotpSecret, seal.TOTP, "secret"}} {
		if got, err := seal.Open(f.value, u.Anchor(), f.purpose); err != nil || got != f.want {
			t.Fatalf("%s after the move: %q %v", f.purpose, got, err)
		}
	}
}
