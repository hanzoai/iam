// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package users

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/cred"
	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/seal"
	_ "hanzo.ai/iam/internal/seal/fixture"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const (
	pw   = "correct horse battery staple"
	seed = "JBSWY3DPEHPK3PXP"
	code = "0d5a7f0e-3a1e-4a1a-9f6c-2b1d3e4f5a6b"
)

// legacy is a database holding hanzo/old with every credential in the form it had
// before sealing, its password digest of the given kind.
func legacy(t *testing.T, kind string) orm.DB {
	t.Helper()
	db, err := store.Open("sqlite", filepath.Join(t.TempDir(), "seal.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := New(db).Create(context.Background(), &CreateInput{User: schema.User{Owner: "hanzo", Name: "old"}}); err != nil {
		t.Fatal(err)
	}
	u := load(t, db)
	if kind == cred.TypeBcrypt {
		digest, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		u.PasswordHash = string(digest)
	} else if u.PasswordHash, err = cred.Hash(pw); err != nil {
		t.Fatal(err)
	}
	u.PasswordType, u.TotpSecret, u.RecoveryCodes = kind, seed, []string{code}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func load(t *testing.T, db orm.DB) *schema.User {
	t.Helper()
	u, err := store.GetUserByName(context.Background(), db, "hanzo", "old")
	if err != nil || u == nil {
		t.Fatalf("load: %v", err)
	}
	return u
}

func signin(t *testing.T, db orm.DB, password string) (ok, locked bool) {
	t.Helper()
	ok, locked, err := Authenticate(context.Background(), db, load(t, db), password, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ok, locked
}

// converted fails unless every credential on u is in the form a row keeps.
func converted(t *testing.T, u *schema.User) {
	t.Helper()
	if !seal.Current(u.PasswordHash) || u.PasswordType != cred.TypeArgon2id {
		t.Fatalf("password not sealed: type %q", u.PasswordType)
	}
	digest, err := seal.Open(u.PasswordHash, u.Anchor(), seal.Password)
	if err != nil || !cred.Verify(cred.TypeArgon2id, pw, digest) {
		t.Fatalf("the sealed digest is not argon2id of the password: %v", err)
	}
	secret, err := seal.Open(u.TotpSecret, u.Anchor(), seal.TOTP)
	if err != nil || secret != seed || !seal.Current(u.TotpSecret) {
		t.Fatalf("secret not sealed: %v", err)
	}
	if len(u.RecoveryCodes) != 1 || u.RecoveryCodes[0] == code || factor.MatchRecovery(u, code) == "" {
		t.Fatal("recovery code not hashed")
	}
	if factor.MatchRecovery(u, u.RecoveryCodes[0]) != "" {
		t.Fatal("the stored digest answers as a code")
	}
}

func TestSigninUpgrades(t *testing.T) {
	for _, kind := range []string{cred.TypeBcrypt, cred.TypeArgon2id} {
		t.Run(kind, func(t *testing.T) {
			db := legacy(t, kind)
			u := load(t, db)
			ok, _, err := Authenticate(context.Background(), db, u, pw, "", time.Now())
			if err != nil || !ok {
				t.Fatalf("sign in: %v %v", ok, err)
			}
			converted(t, load(t, db))
			converted(t, u) // the caller's copy follows the row
			if ok, _ := signin(t, db, pw); !ok {
				t.Fatal("the upgraded row refuses the password")
			}
		})
	}
}

func TestLockoutCountsAcrossUpgrade(t *testing.T) {
	db := legacy(t, cred.TypeBcrypt)
	before := load(t, db).PasswordHash
	for range LockThreshold {
		if ok, _ := signin(t, db, "wrong"); ok {
			t.Fatal("wrong password accepted")
		}
	}
	if ok, locked := signin(t, db, pw); ok || !locked {
		t.Fatalf("not locked: %v %v", ok, locked)
	}
	if u := load(t, db); u.PasswordHash != before || u.SigninWrongTimes != LockThreshold {
		t.Fatalf("a locked or refused sign-in rewrote the row, count %d", u.SigninWrongTimes)
	}
}

func TestConcurrentUpgrade(t *testing.T) {
	db := legacy(t, cred.TypeBcrypt)
	seen := make([]*schema.User, 4)
	for i := range seen {
		seen[i] = load(t, db)
	}
	var wg sync.WaitGroup
	for _, u := range seen {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, locked, err := Authenticate(context.Background(), db, u, pw, "", time.Now()); !ok || locked || err != nil {
				t.Errorf("sign in: %v %v %v", ok, locked, err)
			}
		}()
	}
	wg.Wait()
	row := load(t, db)
	converted(t, row)
	for _, u := range seen {
		if u.PasswordHash != row.PasswordHash || u.TotpSecret != row.TotpSecret {
			t.Fatal("a caller's copy does not follow the row")
		}
	}
}

// A sealed row refuses the sign-in when its key is wrong or gone, counts nothing
// and is left as it is.
func TestSealedFailsClosed(t *testing.T) {
	db := legacy(t, cred.TypeArgon2id)
	signin(t, db, pw)
	sealed := load(t, db).PasswordHash

	held := keyring.Load(keyring.Seal)
	t.Cleanup(func() { keyring.Set(keyring.Seal, held) })
	other := make([]byte, 32)
	rand.Read(other)

	for name, change := range map[string]func(){
		"wrong":   func() { keyring.Set(keyring.Seal, "test "+base64.StdEncoding.EncodeToString(other)) },
		"missing": func() { keyring.Forget(keyring.Seal); t.Setenv(keyring.EnvDir, "") },
	} {
		change()
		ok, _, err := Authenticate(context.Background(), db, load(t, db), pw, "", time.Now())
		if ok || err == nil {
			t.Fatalf("%s key: signed in (%v)", name, err)
		}
		if u := load(t, db); u.PasswordHash != sealed || u.SigninWrongTimes != 0 {
			t.Fatalf("%s key: the row changed", name)
		}
	}
}

// A locked sign-in with the right password does no more work than a wrong one:
// nothing is converted and the row is left alone. The planted secret makes a
// conversion that did run say so in the log.
func TestLockedSigninConvertsNothing(t *testing.T) {
	db := legacy(t, cred.TypeBcrypt)
	u := load(t, db)
	u.TotpSecret = "$seal$gone$AAAA"
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })

	for range LockThreshold {
		signin(t, db, "wrong")
	}
	before := load(t, db)
	if ok, locked := signin(t, db, pw); ok || !locked {
		t.Fatalf("not locked: %v %v", ok, locked)
	}
	after := load(t, db)
	if after.PasswordHash != before.PasswordHash || after.TotpSecret != before.TotpSecret || !slices.Equal(after.RecoveryCodes, before.RecoveryCodes) {
		t.Fatal("a locked sign-in rewrote the row")
	}
	if strings.Contains(logged.String(), "not converted") {
		t.Fatal("a locked sign-in ran the conversion")
	}

	ok, _, err := Authenticate(context.Background(), db, after, pw, "", time.Now().Add(lockWindow+time.Minute))
	if err != nil || !ok || !strings.Contains(logged.String(), "not converted") {
		t.Fatalf("after the lock: %v %v", ok, err)
	}
}

// A secret that does not open never blocks a write that leaves it as it is.
func TestSaveKeepsAnUnopenableSecret(t *testing.T) {
	db := legacy(t, cred.TypeArgon2id)
	u := load(t, db)
	u.TotpSecret = "$seal$gone$AAAA"
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	u = load(t, db)
	if !factor.UseRecovery(u, code) {
		t.Fatal("the recovery code did not match")
	}
	if err := factor.Save(context.Background(), db, u); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got := load(t, db); len(got.RecoveryCodes) != 0 || got.TotpSecret != "$seal$gone$AAAA" {
		t.Fatalf("%d codes left", len(got.RecoveryCodes))
	}
}

// An administrator can reset a password whose stored value does not open.
func TestUpdateReplacesAnUnopenableHash(t *testing.T) {
	db := legacy(t, cred.TypeArgon2id)
	u := load(t, db)
	u.PasswordHash = "$seal$gone$AAAA"
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	const next = "another correct horse battery"
	if _, err := New(db).Update(context.Background(), &UpdateInput{User: schema.User{Owner: "hanzo", Name: "old"}, Password: next}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := signin(t, db, next); !ok {
		t.Fatal("the new password is refused")
	}
}

// A conversion does not write over a value changed since the row was read.
func TestConvertKeepsANewerPassword(t *testing.T) {
	db := legacy(t, cred.TypeArgon2id)
	seen := load(t, db)
	changed := load(t, db)
	digest, err := cred.Hash("newer")
	if err != nil {
		t.Fatal(err)
	}
	changed.PasswordHash = digest
	if err := changed.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := Convert(context.Background(), db, seen, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := load(t, db); got.PasswordHash != digest || seen.PasswordHash != digest {
		t.Fatal("the newer password was written over")
	}
}

// With no key nothing is written unsealed.
func TestNoKeyNoWrite(t *testing.T) {
	db := legacy(t, cred.TypeArgon2id)
	before := load(t, db)

	held := keyring.Load(keyring.Seal)
	t.Cleanup(func() { keyring.Set(keyring.Seal, held) })
	keyring.Forget(keyring.Seal)
	t.Setenv(keyring.EnvDir, "")

	_, err := New(db).Create(context.Background(), &CreateInput{User: schema.User{Owner: "hanzo", Name: "new"}, Password: pw})
	if err == nil {
		t.Fatal("a password was stored with no seal key")
	}
	if u, _ := store.GetUserByName(context.Background(), db, "hanzo", "new"); u != nil {
		t.Fatal("the account was written")
	}
	changed := load(t, db)
	changed.TotpSecret = "KRSXG5CTMVRXEZLU"
	if err := factor.Save(context.Background(), db, changed); err == nil {
		t.Fatal("a new secret was saved with no seal key")
	}
	if u := load(t, db); u.TotpSecret != before.TotpSecret {
		t.Fatal("the row changed")
	}
}
