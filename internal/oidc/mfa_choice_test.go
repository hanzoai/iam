// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/pkg/schema"
)

// both seeds alice with an authenticator AND a phone, preferring prefer, and signs
// her in as far as the second step. It returns the TOTP secret and the challenge.
func both(t *testing.T, app *zip.App, db orm.DB, prefer string) (secret, id string) {
	t.Helper()
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})
	secret = enrolled(t, db, "alice", "pw")
	u := userRow(t, db, "alice")
	u.Phone = "+14155550142"
	factor.Add(u, factor.SMS, "")
	if err := factor.Prefer(u, prefer); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	return secret, signInAgain(t, app)
}

func signInAgain(t *testing.T, app *zip.App) string {
	t.Helper()
	resp, _ := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "alice", "password": "pw", "type": "code", "clientId": "hanzo-app",
	}))
	return challengeOf(t, resp)
}

func factorsOf(t *testing.T, app *zip.App, method, id string, body any) map[string]any {
	t.Helper()
	req := jsonReq(method, PathLoginFactors, body)
	if id != "" {
		req.Header.Set("Cookie", challengeCookie+"="+id)
	}
	_, b := do(t, app, req)
	return decode(t, b)
}

func factorNamed(t *testing.T, m map[string]any, kind string) map[string]any {
	t.Helper()
	list, _ := m["data"].([]any)
	for _, v := range list {
		if f := v.(map[string]any); f["mfaType"] == kind {
			return f
		}
	}
	t.Fatalf("%s is not among the factors: %#v", kind, m)
	return nil
}

func answer(t *testing.T, app *zip.App, id, kind, code string) map[string]any {
	t.Helper()
	return decode(t, mustBody(t, app, map[string]any{
		"type": "code", "clientId": "hanzo-app", "challenge": id, "mfaType": kind, "passcode": code,
	}))
}

// age moves every filed code back, past the resend interval.
func age(t *testing.T, db orm.DB, by time.Duration) {
	t.Helper()
	rows, err := orm.TypedQuery[schema.VerificationRecord](db).GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		r.Time -= int64(by / time.Second)
		if err := r.UpdateCtx(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// The page can learn every factor, which one has a code out, and where it went,
// without learning the number.
func TestFactorsListsTheChoices(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &fakeSender{})
	_, id := both(t, app, db, factor.SMS)

	m := factorsOf(t, app, "GET", id, nil)
	text := factorNamed(t, m, factor.SMS)
	if text["sent"] != true || text["hint"] != "•••• 42" {
		t.Fatalf("sms = %#v, want it sent, to •••• 42", text)
	}
	if retry, _ := text["retryIn"].(float64); retry < 1 || retry > 30 {
		t.Fatalf("retryIn = %v, want within the resend interval", text["retryIn"])
	}
	if f := factorNamed(t, m, factor.App); f["sent"] != false {
		t.Fatalf("app = %#v, want nothing sent", f)
	}
}

// An account that prefers its authenticator can ask for a text, and sign in with it.
func TestAskForATextInsteadOfTheAuthenticator(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	_, id := both(t, app, db, factor.App)
	before := len(f.sent)
	age(t, db, time.Minute)
	m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS})
	if m["status"] != "ok" || factorNamed(t, m, factor.SMS)["sent"] != true {
		t.Fatalf("asking for a text answered %#v", m)
	}
	if len(f.sent) != before+1 || f.sent[before].To != "+14155550142" {
		t.Fatalf("sent %+v, want one text to the account's number", f.sent)
	}
	if got := answer(t, app, id, factor.SMS, f.newest(t)); got["status"] != "ok" {
		t.Fatalf("the texted code was refused: %v", got["msg"])
	}
}

// Asking again at once sends nothing new and keeps the code already out.
func TestAskingTwiceSendsOnce(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	_, id := both(t, app, db, factor.SMS)
	if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS}); m["status"] != "ok" {
		t.Fatalf("a repeat inside the interval was refused: %v", m["msg"])
	}
	if len(f.sent) != 1 {
		t.Fatalf("sent %d texts, want 1", len(f.sent))
	}
	// Starting the sign-in over inside the interval still offers the text.
	again := signInAgain(t, app)
	factorNamed(t, factorsOf(t, app, "GET", again, nil), factor.SMS)
	if got := answer(t, app, again, factor.SMS, f.newest(t)); got["status"] != "ok" {
		t.Fatalf("the code already out was refused: %v", got["msg"])
	}
}

func TestSendsAreBounded(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	_, id := both(t, app, db, factor.SMS)
	for i := 0; i < maxSends; i++ {
		age(t, db, time.Minute)
		if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS}); m["status"] != "ok" {
			t.Fatalf("send %d refused: %v", i+1, m["msg"])
		}
	}
	age(t, db, time.Minute)
	if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS}); m["status"] != "error" {
		t.Fatalf("send %d was allowed", maxSends+1)
	}
	if len(f.sent) != maxSends+1 {
		t.Fatalf("sent %d, want %d", len(f.sent), maxSends+1)
	}
}

// Only an offered, delivered factor is served, and only to a live held sign-in.
func TestSendRefusesWhatWasNotOffered(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	_, id := both(t, app, db, factor.SMS)
	n := len(f.sent)
	for _, kind := range []string{factor.Email, factor.App, "", "carrier-pigeon"} {
		if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": kind, "dest": "evil@example.com"}); m["status"] != "error" {
			t.Fatalf("%q was served: %#v", kind, m)
		}
	}
	for _, bad := range []string{"", "nope"} {
		m := factorsOf(t, app, "POST", bad, map[string]string{"mfaType": factor.SMS})
		if m["status"] != "error" || m["code"] != CodeLoginRequired {
			t.Fatalf("challenge %q was served: %#v", bad, m)
		}
		if m := factorsOf(t, app, "GET", bad, nil); m["code"] != CodeLoginRequired {
			t.Fatalf("challenge %q was listed: %#v", bad, m)
		}
	}
	// A challenge of another kind is not a held sign-in.
	other, err := MintChallenge(context.Background(), db, KindAssert, "hanzo/alice", "", []string{factor.SMS}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m := factorsOf(t, app, "POST", other, map[string]string{"mfaType": factor.SMS}); m["status"] != "error" {
		t.Fatalf("a passkey challenge sent a text: %#v", m)
	}
	if len(f.sent) != n {
		t.Fatalf("%d message(s) were sent", len(f.sent)-n)
	}
}

// A code that could not be sent does not read as sent.
func TestFailedSendIsNotSent(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	_, id := both(t, app, db, factor.SMS)
	age(t, db, time.Minute)
	f.err = errors.New("carrier refused")
	if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS}); m["status"] != "error" {
		t.Fatalf("a failed send answered %#v", m)
	}
	if text := factorNamed(t, factorsOf(t, app, "GET", id, nil), factor.SMS); text["sent"] != false || text["retryIn"] != nil {
		t.Fatalf("after a failed send sms = %#v", text)
	}
}

// A mistyped digit is a retry; the allowance ends, and then the right code fails too.
func TestWrongAnswersAreForgivenThenNot(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &fakeSender{})
	secret, id := both(t, app, db, factor.App)
	if m := answer(t, app, id, factor.App, "000000"); m["code"] != CodeFactorRefused {
		t.Fatalf("first miss = %#v, want it retryable", m)
	}
	if m := answer(t, app, id, factor.App, passcode(t, secret)); m["status"] != "ok" {
		t.Fatalf("the right code after one miss was refused: %v", m["msg"])
	}

	id = signInAgain(t, app)
	for i := 1; i <= maxTries; i++ {
		want := CodeFactorRefused
		if i == maxTries {
			want = CodeLoginRequired
		}
		if m := answer(t, app, id, factor.App, "000000"); m["code"] != want {
			t.Fatalf("miss %d = %#v, want %s", i, m, want)
		}
	}
	if m := answer(t, app, id, factor.App, passcode(t, secret)); m["status"] != "error" {
		t.Fatalf("the sign-in survived %d misses", maxTries)
	}
}

// Starting over does not buy a fresh allowance.
func TestMissesAreBoundedAcrossSignIns(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	bindSender(t, &fakeSender{})
	secret, id := both(t, app, db, factor.App)
	for n := 0; n < maxMisses; {
		for i := 0; i < maxTries && n < maxMisses; i++ {
			answer(t, app, id, factor.App, "000000")
			n++
		}
		id = signInAgain(t, app)
	}
	m := answer(t, app, id, factor.App, passcode(t, secret))
	if m["status"] != "error" || !strings.Contains(m["msg"].(string), "too many") {
		t.Fatalf("after %d misses the right code answered %#v", maxMisses, m)
	}
	if n := tokens(t, db); n != 0 {
		t.Fatalf("%d token row(s) persisted", n)
	}
}

// A sign-in that came through another identity provider is chosen for the same way.
func TestFederatedSignInListsAndSends(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	both(t, app, db, factor.App)
	age(t, db, time.Minute)
	n := len(f.sent)
	id, err := MintChallenge(context.Background(), db, KindFederation, "hanzo/alice", "{}", []string{factor.App, factor.SMS}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	factorNamed(t, factorsOf(t, app, "GET", id, nil), factor.App)
	if m := factorsOf(t, app, "POST", id, map[string]string{"mfaType": factor.SMS}); m["status"] != "ok" {
		t.Fatalf("a federated sign-in could not ask for a text: %v", m["msg"])
	}
	if len(f.sent) != n+1 {
		t.Fatalf("sent %d, want one", len(f.sent)-n)
	}
}

func TestMask(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		{factor.SMS, "+14155550142", "•••• 42"},
		{factor.SMS, "42", ""},
		{factor.Email, "alice@example.com", "a•••@example.com"},
		{factor.Email, "@example.com", ""},
		{factor.Email, "", ""},
	} {
		if got := mask(c.kind, c.in); got != c.want {
			t.Errorf("mask(%s, %q) = %q, want %q", c.kind, c.in, got, c.want)
		}
	}
}
