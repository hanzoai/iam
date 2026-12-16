// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
)

// A resend is charged to the held sign-in whichever route asks for it.
func TestEveryResendIsCounted(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})
	seedUser(t, db, "dana", "dana@hanzo.ai", "pw")
	u := userRow(t, db, "dana")
	u.Phone = "+14155550199"
	factor.Add(u, factor.SMS, "")
	if err := factor.Prefer(u, factor.SMS); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, _ := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "dana", "password": "pw", "type": "code", "clientId": "hanzo-app",
	}))
	challenge := challengeOf(t, resp)
	first := len(f.sent)

	at := time.Now()
	nowFunc = func() time.Time { return at }
	t.Cleanup(func() { nowFunc = time.Now })
	for range maxSends + 4 {
		at = at.Add(otp.ResendInterval + time.Second)
		do(t, app, jsonReq("POST", PathLogin, map[string]any{
			"type": "code", "clientId": "hanzo-app", "challenge": challenge, "resend": true,
		}))
		at = at.Add(otp.ResendInterval + time.Second)
		do(t, app, jsonReq("POST", PathMfaSend, map[string]any{"challenge": challenge, "mfaType": factor.SMS}))
	}
	if got := len(f.sent) - first; got != maxSends {
		t.Fatalf("one sign-in sent %d more codes, want %d", got, maxSends)
	}
}

// The challenge cookie alone does not let another page send a code.
func TestAnotherPageCannotSendACode(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	f := &fakeSender{}
	bindSender(t, f)
	seedApp(t, db, appOpts{clientID: "hanzo-app", secret: "s3cret"})
	seedUser(t, db, "dana", "dana@hanzo.ai", "pw")
	u := userRow(t, db, "dana")
	u.Phone = "+14155550199"
	factor.Add(u, factor.SMS, "")
	if err := factor.Prefer(u, factor.SMS); err != nil {
		t.Fatal(err)
	}
	if err := u.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, _ := do(t, app, jsonReq("POST", PathLogin, map[string]string{
		"organization": "hanzo", "username": "dana", "password": "pw", "type": "code", "clientId": "hanzo-app",
	}))
	challenge := challengeOf(t, resp)
	first := len(f.sent)
	at := time.Now().Add(otp.ResendInterval + time.Second)
	nowFunc = func() time.Time { return at }
	t.Cleanup(func() { nowFunc = time.Now })

	for path, form := range map[string]string{
		PathLoginFactors: "mfaType=sms",
		PathMfaSend:      "mfaType=sms",
		PathLogin:        "type=code&clientId=hanzo-app&resend=true",
	} {
		req, err := http.NewRequest("POST", path, strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		req.AddCookie(&http.Cookie{Name: challengeCookie, Value: challenge})
		do(t, app, req)
		if len(f.sent) != first {
			t.Fatalf("a form posted to %s from another page sent a code", path)
		}
	}

	// The page itself still can.
	req := jsonReq("POST", PathMfaSend, map[string]any{"mfaType": factor.SMS})
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(&http.Cookie{Name: challengeCookie, Value: challenge})
	do(t, app, req)
	if len(f.sent) != first+1 {
		t.Fatalf("the sign-in page sent %d codes, want 1", len(f.sent)-first)
	}
}
