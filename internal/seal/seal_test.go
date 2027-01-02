// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package seal

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/keyring"
)

func line(t *testing.T, id string) string {
	t.Helper()
	raw := make([]byte, size)
	rand.Read(raw)
	return id + " " + base64.StdEncoding.EncodeToString(raw) + "\n"
}

// mount points the key directory at a temporary one holding body.
func mount(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(keyring.EnvDir, dir)
	if body == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, keyring.Seal), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sealed(t *testing.T, value, user, purpose string) string {
	t.Helper()
	out, err := Seal(value, user, purpose)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoundTrip(t *testing.T) {
	mount(t, line(t, "k1"))
	a, b := sealed(t, "secret", "u1", Password), sealed(t, "secret", "u1", Password)
	if !strings.HasPrefix(a, "$seal$k1$") || strings.Contains(a, "secret") || a == b {
		t.Fatalf("sealed form: %q %q", a, b)
	}
	got, err := Open(a, "u1", Password)
	if err != nil || got != "secret" {
		t.Fatalf("open: %q %v", got, err)
	}
}

func TestBound(t *testing.T) {
	mount(t, line(t, "k1"))
	v := sealed(t, "secret", "u1", Password)
	if got, err := Open(v, "u2", Password); err == nil || got != "" {
		t.Fatal("opened for another user")
	}
	if got, err := Open(v, "u1", TOTP); err == nil || got != "" {
		t.Fatal("opened for another purpose")
	}
}

func TestWrongKey(t *testing.T) {
	mount(t, line(t, "k1"))
	v := sealed(t, "secret", "u1", Password)
	mount(t, line(t, "k1"))
	if got, err := Open(v, "u1", Password); err == nil || got != "" {
		t.Fatal("opened under another key with the same id")
	}
	mount(t, line(t, "k2"))
	if got, err := Open(v, "u1", Password); err == nil || got != "" {
		t.Fatal("opened with the key id not held")
	}
}

func TestMissingKey(t *testing.T) {
	mount(t, line(t, "k1"))
	v := sealed(t, "secret", "u1", Password)
	mount(t, "")
	if err := Ready(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("ready: %v", err)
	}
	if out, err := Seal("secret", "u1", Password); err == nil || out != "" {
		t.Fatalf("sealed with no key: %q", out)
	}
	if got, err := Open(v, "u1", Password); !errors.Is(err, ErrNoKey) || got != "" {
		t.Fatalf("open with no key: %q %v", got, err)
	}
}

func TestRotation(t *testing.T) {
	one, two := line(t, "k1"), line(t, "k2")
	mount(t, one)
	old := sealed(t, "secret", "u1", Password)

	mount(t, two+one)
	if got, err := Open(old, "u1", Password); err != nil || got != "secret" {
		t.Fatalf("the earlier key stopped opening: %v", err)
	}
	if Current(old) {
		t.Fatal("a value under the earlier key reads as current")
	}
	next := sealed(t, "secret", "u1", Password)
	if !strings.HasPrefix(next, "$seal$k2$") || !Current(next) {
		t.Fatalf("the first key does not seal: %q", next)
	}

	mount(t, two)
	if _, err := Open(old, "u1", Password); err == nil {
		t.Fatal("a retired key still opens")
	}
}

func TestMalformed(t *testing.T) {
	good := line(t, "k1")
	for _, body := range []string{"k1", "k1 short", good + good, good + "junk", "k$1 " + strings.Fields(good)[1]} {
		mount(t, body)
		if err := Ready(); err == nil {
			t.Errorf("a malformed key file was accepted (%d bytes)", len(body))
		}
	}
	mount(t, good)
	for _, v := range []string{"$seal$", "$seal$k1", "$seal$k1$!!", "$seal$k1$AAAA"} {
		if got, err := Open(v, "u1", Password); err == nil || got != "" {
			t.Errorf("%q opened", v)
		}
	}
}
