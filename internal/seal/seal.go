// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package seal encrypts a short credential value under a key the deployment
// mounts beside the signing keys, so a copy of the database alone yields none.
//
// The key file is $IAM_SIGNING_KEYS/seal, one "<id> <base64 of 32 bytes>" per
// line. The first line seals; every line opens.
//
// A sealed value is "$seal$<id>$<base64(nonce, ciphertext, tag)>", AES-256-GCM
// with a random 96-bit nonce. The user and the purpose are its associated data,
// so a value moved to another row or field does not open.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"hanzo.ai/iam/internal/keyring"
)

// The purposes a value is sealed for.
const (
	Password = "password"
	TOTP     = "totp"
)

const prefix = "$seal$"

// size is the AES-256 key length.
const size = 32

// ErrNoKey is a process with no seal key mounted.
var ErrNoKey = errors.New("seal: no key at $" + keyring.EnvDir + "/" + keyring.Seal)

type key struct {
	id   string
	aead cipher.AEAD
}

// keys reads the key file. One bad line refuses the whole file. No error
// quotes the file's content.
func keys() ([]key, error) {
	var ring []key
	seen := map[string]bool{}
	n := 0
	for line := range strings.Lines(keyring.Load(keyring.Seal)) {
		n++
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		bad := fmt.Errorf("seal: key file line %d is not \"<id> <base64 of %d bytes>\"", n, size)
		if len(f) != 2 || !keyring.Addressable(f[0]) || seen[f[0]] {
			return nil, bad
		}
		raw, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil || len(raw) != size {
			return nil, bad
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, bad
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		seen[f[0]] = true
		ring = append(ring, key{id: f[0], aead: aead})
	}
	if len(ring) == 0 {
		return nil, ErrNoKey
	}
	return ring, nil
}

// Ready reports whether this process holds a usable seal key.
func Ready() error {
	_, err := keys()
	return err
}

// Sealed reports whether value is in the sealed form.
func Sealed(value string) bool { return strings.HasPrefix(value, prefix) }

// ID is the id of the key value is sealed under, "" for a value not sealed.
func ID(value string) string {
	rest, ok := strings.CutPrefix(value, prefix)
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "$")
	return id
}

// Current reports whether value is sealed under the key that seals now.
func Current(value string) bool {
	ring, err := keys()
	return err == nil && strings.HasPrefix(value, prefix+ring[0].id+"$")
}

func bind(user, purpose string) []byte { return []byte(purpose + "\x00" + user) }

// Seal encrypts value for one user and purpose under the first key. With no key
// it fails; it never answers the value itself.
func Seal(value, user, purpose string) (string, error) {
	if value == "" || user == "" || purpose == "" {
		return "", errors.New("seal: a value, a user and a purpose are required")
	}
	ring, err := keys()
	if err != nil {
		return "", err
	}
	box := ring[0].aead.Seal(nil, nil, []byte(value), bind(user, purpose))
	return prefix + ring[0].id + "$" + base64.RawStdEncoding.EncodeToString(box), nil
}

// Open returns the plain form of value. A value not in the sealed form is
// returned as it is. A sealed value that does not open is an error, logged
// without the value.
func Open(value, user, purpose string) (string, error) {
	if !Sealed(value) {
		return value, nil
	}
	plain, err := open(value, user, purpose)
	if err != nil {
		fmt.Fprintf(os.Stderr, "iam: ERROR the %s of user %s does not open: %v\n", purpose, user, err)
	}
	return plain, err
}

func open(value, user, purpose string) (string, error) {
	id, body, ok := strings.Cut(strings.TrimPrefix(value, prefix), "$")
	if !ok || !keyring.Addressable(id) {
		return "", errors.New("seal: malformed value")
	}
	ring, err := keys()
	if err != nil {
		return "", err
	}
	for _, k := range ring {
		if k.id != id {
			continue
		}
		box, err := base64.RawStdEncoding.DecodeString(body)
		if err != nil {
			return "", errors.New("seal: malformed value")
		}
		plain, err := k.aead.Open(nil, nil, box, bind(user, purpose))
		if err != nil {
			return "", fmt.Errorf("seal: wrong key %q, user or purpose", id)
		}
		return string(plain), nil
	}
	return "", fmt.Errorf("seal: key %q is not held", id)
}
