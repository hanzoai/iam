// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"errors"
	"testing"
)

// ScopeToken is RFC 6749 §3.3's scope-token and nothing wider: one or more of
// %x21 / %x23-5B / %x5D-7E.
func TestScopeToken(t *testing.T) {
	for _, s := range []string{"openid", "write:admin", "read:repository", "offline_access", "https://api.example.com/x.read", "!", "~", "[a]"} {
		if !ScopeToken(s) {
			t.Errorf("ScopeToken(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", " ", "openid write:admin", "openid\twrite:admin", "a\nb", " a", "a ", `a"b`, `a\b`, "caf\u00e9", "a\x00", "a\x7f", "\u00a0"} {
		if ScopeToken(s) {
			t.Errorf("ScopeToken(%q) = true, want false", s)
		}
	}
}

// The rule sits on the row: a create, and an update of a row already stored,
// refuse a scope name that is not one scope-token. An item with an empty name
// declares nothing and passes.
func TestApplication_ScopeNamesAreScopeTokens(t *testing.T) {
	for _, name := range []string{"openid write:admin", " write:admin", "write:admin\n"} {
		a := &Application{Owner: "acme", Organization: "acme", Scopes: []*ScopeItem{{Name: "openid"}, {Name: name}}}
		if err := a.BeforeCreate(); !errors.Is(err, ErrScopeName) {
			t.Errorf("BeforeCreate with scope %q = %v, want ErrScopeName", name, err)
		}
		if err := a.BeforeUpdate(a); !errors.Is(err, ErrScopeName) {
			t.Errorf("BeforeUpdate with scope %q = %v, want ErrScopeName", name, err)
		}
	}
	ok := &Application{Owner: "acme", Organization: "acme", Scopes: []*ScopeItem{nil, {Name: ""}, {Name: "openid"}, {Name: "write:admin"}}}
	if err := ok.BeforeCreate(); err != nil {
		t.Errorf("BeforeCreate of scope-tokens = %v, want nil", err)
	}
}

func TestReservedScope(t *testing.T) {
	for s, want := range map[string]bool{"read:admin": true, "write:admin": true, "write:repository": false, "admin": false, "write:admin ": false, "Write:Admin": false} {
		if got := ReservedScope(s); got != want {
			t.Errorf("ReservedScope(%q) = %v, want %v", s, got, want)
		}
	}
}
