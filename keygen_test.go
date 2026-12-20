// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	policy "hanzo.ai/authz"
)

// keygen writes a private key the signer can read, prints only the public half, and
// never overwrites a key that exists.
func TestKeygen(t *testing.T) {
	out := filepath.Join(t.TempDir(), "keys", "cert-dev")
	cmd := keygenCmd()
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"--out", out})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("the private key file is %v, want 0400", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(out)
	j, err := policy.ParseJWK(raw)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := j.PrivateKey()
	if err != nil {
		t.Fatalf("the written key is not a signing key: %v", err)
	}
	if j.Kid != "cert-dev" {
		t.Fatalf("kid = %q, want the file name", j.Kid)
	}

	printed := stdout.String()
	if strings.Contains(printed, j.Priv) || strings.Contains(printed, `"priv"`) {
		t.Fatal("keygen printed private key material")
	}
	var pub string
	for _, line := range strings.Split(printed, "\n") {
		if v, ok := strings.CutPrefix(line, "certificate "); ok {
			pub = v
		}
	}
	pj, err := policy.ParseJWK([]byte(pub))
	if err != nil {
		t.Fatalf("printed certificate: %v", err)
	}
	pk, err := pj.PublicKey()
	if err != nil || !pk.Equal(sk.PublicKey()) {
		t.Fatalf("the printed certificate is not the written key's public half: %v", err)
	}

	again := keygenCmd()
	again.SetOut(&bytes.Buffer{})
	again.SetArgs([]string{"--out", out})
	if err := again.Execute(); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if after, _ := os.ReadFile(out); !bytes.Equal(after, raw) {
		t.Fatal("the existing key changed")
	}
}
