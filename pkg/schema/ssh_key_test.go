// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "testing"

func TestSshKeyValidation(t *testing.T) {
	validKeys := []struct {
		name string
		raw  string
		want string
	}{
		{
			"mldsa65",
			"ssh-mldsa-65 AAAAC3NzaC1tbGRzYS02NQAAABBBBBCCCCDDDD1234567890 dgx@hanzo\n",
			"ssh-mldsa-65 AAAAC3NzaC1tbGRzYS02NQAAABBBBBCCCCDDDD1234567890 dgx@hanzo",
		},
		{
			"mldsa87",
			"ssh-mldsa-87 AAAAC3NzaC1tbGRzYS04NwAAABBBBBCCCCDDDD1234567890 dgx@hanzo\n",
			"ssh-mldsa-87 AAAAC3NzaC1tbGRzYS04NwAAABBBBBCCCCDDDD1234567890 dgx@hanzo",
		},
		{
			"mldsa44",
			"ssh-mldsa-44 AAAAC3NzaC1tbGRzYS00NAAAABBBBBCCCCDDDD1234567890 dgx@hanzo\n",
			"ssh-mldsa-44 AAAAC3NzaC1tbGRzYS00NAAAABBBBBCCCCDDDD1234567890 dgx@hanzo",
		},
		{
			"ed25519",
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo\n",
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo",
		},
	}
	for _, tc := range validKeys {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateSshPublicKey(tc.raw)
			if err != nil {
				t.Fatalf("expected valid key, got error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	want := validKeys[3].want

	rejected := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"},
		{"options prefix", `command="/bin/sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj`},
		{"retired dsa", "ssh-dss AAAAB3NzaC1kc3MAAACBAJk="},
		{"retired ecdsa p256", "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY="},
		{"retired ecdsa p384", "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQ="},
		{"retired ecdsa p521", "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjE="},
		{"retired sk-ecdsa p256", "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20="},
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
