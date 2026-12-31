// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/url"
	"sync"
	"testing"
	"time"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/orm"
)

// counter is a transport that only counts.
type counter struct {
	mu sync.Mutex
	n  int
}

func (s *counter) Send(context.Context, otp.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return nil
}

func (s *counter) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// together runs n calls at once.
func together(n int, call func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; call(i) }()
	}
	close(start)
	wg.Wait()
}

func judged(t *testing.T, db orm.DB) int {
	t.Helper()
	rows, err := orm.TypedQuery[schema.LoginChallenge](db).GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		n += r.Tries
	}
	return n
}

func giveRecovery(t *testing.T, db orm.DB, code string) {
	t.Helper()
	u := userRow(t, db, "alice")
	h, err := factor.HashRecovery(code)
	if err != nil {
		t.Fatal(err)
	}
	u.RecoveryCodes = []string{h}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Answers given at once over many held sign-ins share ONE account allowance.
func TestAccountMisses_holdUnderConcurrency(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	_, id := both(t, app, db, factor.App)
	ids := []string{id}
	for len(ids) < 8 {
		ids = append(ids, signInAgain(t, app))
	}
	together(len(ids)*maxTries, func(i int) { answer(t, app, ids[i%len(ids)], factor.App, "000000") })
	if n := judged(t, db); n > maxMisses {
		t.Fatalf("%d wrong answers were judged, want at most %d", n, maxMisses)
	}
}

// The allowance is timed by the answer, so an old held sign-in buys nothing.
func TestAccountMisses_countByWhenAnswered(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	_, id := both(t, app, db, factor.App)
	ids := []string{id}
	for len(ids) < 4 {
		ids = append(ids, signInAgain(t, app))
	}
	rows, _ := orm.TypedQuery[schema.LoginChallenge](db).GetAll(context.Background())
	for _, r := range rows {
		r.CreatedTime = time.Now().Add(-missWindow - time.Minute).UTC().Format(time.RFC3339)
		if err := r.UpdateCtx(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range ids {
		for range maxTries {
			answer(t, app, id, factor.App, "000000")
		}
	}
	if n := judged(t, db); n > maxMisses {
		t.Fatalf("%d wrong answers were judged, want at most %d", n, maxMisses)
	}
}

// Whoever knows the password can use up the guesses, not the way back in.
func TestRecoveryCode_answersAnAccountOutOfGuesses(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	_, id := both(t, app, db, factor.App)
	giveRecovery(t, db, "recover-me")
	for range maxMisses / maxTries {
		for range maxTries {
			answer(t, app, id, factor.App, "000000")
		}
		id = signInAgain(t, app)
	}
	if m := answer(t, app, id, factor.App, "000000"); m["status"] == "ok" || judged(t, db) > maxMisses {
		t.Fatalf("the account's guesses are not spent: %v", m)
	}
	id = signInAgain(t, app)
	m := decode(t, mustBody(t, app, map[string]any{
		"type": "code", "clientId": "hanzo-app", "challenge": id, "recoveryCode": "recover-me",
	}))
	if m["status"] != "ok" {
		t.Fatalf("a valid recovery code was refused: %v", m)
	}
}

// One recovery code finishes one sign-in, however many present it at once.
func TestRecoveryCode_isSpentOnce(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	_, id := both(t, app, db, factor.App)
	giveRecovery(t, db, "recover-me")
	ids := []string{id}
	for len(ids) < 6 {
		ids = append(ids, signInAgain(t, app))
	}
	together(len(ids), func(i int) {
		mustBody(t, app, map[string]any{"type": "code", "clientId": "hanzo-app", "challenge": ids[i], "recoveryCode": "recover-me"})
	})
	if n := tokens(t, db); n != 1 {
		t.Fatalf("one recovery code finished %d sign-ins, want 1", n)
	}
}

// An authenticator code finishes one sign-in (RFC 6238 §5.2).
func TestAuthenticatorCode_isSpentOnce(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	secret, id := both(t, app, db, factor.App)
	code := passcode(t, secret)
	if m := answer(t, app, id, factor.App, code); m["status"] != "ok" {
		t.Fatalf("first use refused: %v", m)
	}
	if m := answer(t, app, signInAgain(t, app), factor.App, code); m["status"] == "ok" {
		t.Fatal("the same code finished a second sign-in")
	}
}

// Requests made together send one message between them.
func TestSends_oneMessageUnderConcurrency(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	s := &counter{}
	bindSender(t, s)
	_, id := both(t, app, db, factor.App)
	ids := []string{id}
	for len(ids) < 6 {
		ids = append(ids, signInAgain(t, app))
	}
	age(t, db, time.Minute)
	before := s.sent()
	together(len(ids)*3, func(i int) {
		factorsOf(t, app, "POST", ids[i%len(ids)], map[string]string{"mfaType": factor.SMS})
	})
	if n := s.sent() - before; n != 1 {
		t.Fatalf("%d messages were sent, want 1", n)
	}
}

// Guessing a code dead does not buy a fresh message, and neither does asking for
// many at once before signing in at all.
func TestSends_publicCodeKeepsTheInterval(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	s := &counter{}
	bindSender(t, s)
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret", codeSignin: true})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	u := userRow(t, db, "alice")
	u.Phone = "+14155550142"
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	org := orm.New[schema.Organization](db)
	org.Owner, org.Name = "admin", "hanzo"
	org.SetId("admin/hanzo")
	if err := org.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	ask := func() {
		do(t, app, formReq("POST", PathVerificationCodes, url.Values{
			"dest": {"+14155550142"}, "type": {"phone"}, "applicationId": {"admin/hanzo-app"},
		}))
	}
	together(12, func(int) { ask() })
	if n := s.sent(); n != 1 {
		t.Fatalf("%d messages were sent together, want 1", n)
	}
	for range otp.MaxAttempts {
		mustBody(t, app, map[string]any{
			"organization": "hanzo", "username": "+14155550142", "code": "000000", "type": "code", "clientId": "hanzo-app",
		})
	}
	ask()
	if n := s.sent(); n != 1 {
		t.Fatalf("guessing bought a fresh message: %d sent", n)
	}
}

// textFirst signs alice in with a texted code, holding exactly what set says.
func textFirst(t *testing.T, set func(*schema.User)) (map[string]any, orm.DB) {
	t.Helper()
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{platform: true, clientID: "hanzo-app", secret: "s3cret", codeSignin: true})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	u := userRow(t, db, "alice")
	u.Phone = "+14155550142"
	set(u)
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := otp.Issue(context.Background(), db, "hanzo", u.Phone, "", u, time.Now()); err != nil {
		t.Fatal(err)
	}
	return decode(t, mustBody(t, app, map[string]any{
		"organization": "hanzo", "username": u.Phone, "code": f.newest(t), "type": "code", "clientId": "hanzo-app",
	})), db
}

// A phone number alone opens neither a session nor enrollment, whatever the account
// holds.
func TestTextedCode_aloneAddsNothing(t *testing.T) {
	for name, set := range map[string]func(*schema.User){
		"nothing held, address unconfirmed": func(*schema.User) {},
		"nothing held, address confirmed":   func(u *schema.User) { u.EmailVerified = true },
		"text held, address confirmed": func(u *schema.User) {
			u.EmailVerified = true
			factor.Add(u, factor.SMS, "")
			_ = factor.Prefer(u, factor.SMS)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, db := textFirst(t, set)
			if m["data"] == RequiredMfa || tokens(t, db) != 0 {
				t.Fatalf("a texted code alone answered %v", m)
			}
			if u := userRow(t, db, "alice"); u.EmailVerified && m["data"] != NextMfa {
				t.Fatalf("a confirmed address was not asked for: %v", m)
			}
		})
	}
}

// When none of the account's factors can be asked for, its recovery code still is.
func TestRecoveryCode_answersWhenNothingElseCan(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &counter{})
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})
	seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
	u := userRow(t, db, "alice")
	factor.Add(u, factor.SMS, "") // and no number on file
	if err := factor.Prefer(u, factor.SMS); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	signIn := func() (map[string]any, string) {
		resp, b := do(t, app, jsonReq("POST", PathLogin, map[string]any{
			"organization": "hanzo", "username": "alice", "password": "pw", "type": "code", "clientId": "hanzo-app",
		}))
		m := decode(t, b)
		if m["data"] != NextMfa {
			return m, ""
		}
		return m, challengeOf(t, resp)
	}
	if m, _ := signIn(); m["status"] == "ok" {
		t.Fatalf("no factor and no recovery code was let through: %v", m)
	}
	giveRecovery(t, db, "recover-me")
	m, id := signIn()
	if id == "" {
		t.Fatalf("a recovery code was not asked for: %v", m)
	}
	m = decode(t, mustBody(t, app, map[string]any{"type": "code", "clientId": "hanzo-app", "challenge": id, "recoveryCode": "recover-me"}))
	if m["status"] != "ok" || m["data"] != RequiredMfa || tokens(t, db) != 0 {
		t.Fatalf("recovery on an account that still owes enrollment answered %v", m)
	}
}
