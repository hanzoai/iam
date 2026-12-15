// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "testing"

func TestSshKeyValidation(t *testing.T) {
	valid := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo\n"
	got, err := ValidateSshPublicKey(valid)
	if err != nil {
		t.Fatalf("expected valid key, got error: %v", err)
	}
	want := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	rejected := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"},
		{"options prefix", `command="/bin/sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj`},
		{"retired dsa", "ssh-dss AAAAB3NzaC1kc3MAAACBAJk="},
		{"multi line", want + "\n" + want},
		{"missing key material", "ssh-ed25519 short"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateSshPublicKey(tc.raw); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}
}
