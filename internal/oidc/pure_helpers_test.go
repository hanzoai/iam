// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"testing"
)

// A grab-bag of pure decision helpers behind signup: the password floor + org
// options and the display-name precedence.

// passwordPolicyError enforces the platform floor first, then the org's additive
// options.
func TestPasswordPolicyError(t *testing.T) {
	cases := []struct {
		name     string
		options  []string
		password string
		wantMsg  string // "" means accepted
	}{
		{"empty", nil, "", "password cannot be empty"},
		{"below floor", nil, "abcdefg", "the password must have at least 8 characters"},
		{"single repeated rune", nil, "aaaaaaaa", "the password must not be a single repeated character"},
		{"floor met no options", nil, "abcdefgh", ""},
		{"Aa123 missing classes", []string{"Aa123"}, "abcdefgh", "the password must contain at least one uppercase letter, one lowercase letter and one digit"},
		{"Aa123 satisfied", []string{"Aa123"}, "Abcdefg1", ""},
		{"SpecialChar missing", []string{"SpecialChar"}, "Abcdefg1", "the password must contain at least one special character"},
		{"SpecialChar satisfied", []string{"SpecialChar"}, "Abcdef1!", ""},
		{"NoRepeat adjacent", []string{"NoRepeat"}, "aabcdefg", "the password must not contain any repeated characters"},
		{"NoRepeat satisfied", []string{"NoRepeat"}, "abcdefgh", ""},
		{"AtLeast6 arm runs above floor", []string{"AtLeast6"}, "abcdefgh", ""},
		{"AtLeast8 arm runs above floor", []string{"AtLeast8"}, "abcdefgh", ""},
		{"all options satisfied", []string{"Aa123", "SpecialChar", "NoRepeat"}, "Abcdef1!", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := passwordPolicyError(tc.options, tc.password); got != tc.wantMsg {
				t.Fatalf("passwordPolicyError = %q, want %q", got, tc.wantMsg)
			}
		})
	}
}

// isSingleRepeatedRune is the length-floor's trivial-evasion guard.
func TestIsSingleRepeatedRune(t *testing.T) {
	cases := []struct {
		s    string
		want bool
	}{
		{"a", true},
		{"aaaaaaaa", true},
		{"……", true},
		{"ab", false},
		{"aaab", false},
	}
	for _, tc := range cases {
		if got := isSingleRepeatedRune(tc.s); got != tc.want {
			t.Errorf("isSingleRepeatedRune(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

// displayName follows v1's precedence: composite name, then explicit name, then
// the username as a last resort.
func TestDisplayName(t *testing.T) {
	cases := []struct {
		name string
		form signupForm
		want string
	}{
		{"first and last", signupForm{FirstName: "Jane", LastName: "Doe", Name: "ignored", Username: "jd"}, "Jane Doe"},
		{"first only", signupForm{FirstName: "Jane", Username: "jd"}, "Jane"},
		{"last only", signupForm{LastName: "Doe", Username: "jd"}, "Doe"},
		{"blank names fall to display name", signupForm{FirstName: " ", LastName: " ", Name: "Display", Username: "jd"}, "Display"},
		{"display name only", signupForm{Name: "Display", Username: "jd"}, "Display"},
		{"username last resort", signupForm{Username: "jd"}, "jd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayName(tc.form); got != tc.want {
				t.Fatalf("displayName = %q, want %q", got, tc.want)
			}
		})
	}
}
