// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// heldDB stops the next transactions the function named `at` opens, before they
// begin, until release.
type heldDB struct {
	orm.DB
	mu      sync.Mutex
	at      string
	left    int
	arrived chan struct{}
	open    chan struct{}
}

func (h *heldDB) hold(at string, n int) (arrived <-chan struct{}, release func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.at, h.left = at, n
	h.arrived, h.open = make(chan struct{}, n), make(chan struct{})
	open := h.open
	return h.arrived, func() { close(open) }
}

func (h *heldDB) wait() {
	var pcs [32]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs[:])])
	h.mu.Lock()
	at, arrived, open := h.at, h.arrived, h.open
	found := false
	for f, more := frames.Next(); at != "" && h.left > 0; f, more = frames.Next() {
		if strings.Contains(f.Function, at) {
			found = true
			h.left--
			break
		}
		if !more {
			break
		}
	}
	h.mu.Unlock()
	if found {
		arrived <- struct{}{}
		<-open
	}
}

func (h *heldDB) RunInTransaction(ctx context.Context, fn func(orm.DB) error) error {
	h.wait()
	return h.DB.RunInTransaction(ctx, fn)
}

func (h *heldDB) RunInTransactionWith(ctx context.Context, o *orm.TxOptions, fn func(orm.DB) error) error {
	h.wait()
	return h.DB.RunInTransactionWith(ctx, o, fn)
}

func holding(rows orm.DB) (*zip.App, *heldDB) {
	db := &heldDB{DB: rows}
	app := zip.New(zip.Config{AppName: "held", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	return app, db
}

// aliceHolds counts alice's sessions and token rows.
func aliceHolds(t *testing.T, db orm.DB) (sessions, rows int) {
	t.Helper()
	ss, err := orm.TypedQuery[schema.Session](db).Filter("Owner=", "hanzo").Filter("Name=", "alice").GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		sessions += len(s.SessionId)
	}
	ts, err := orm.TypedQuery[schema.Token](db).Filter("User=", "hanzo/alice").GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return sessions, len(ts)
}

type answered struct {
	status int
	body   string
	header http.Header
}

func send(app *zip.App, req *http.Request) <-chan answered {
	out := make(chan answered, 1)
	go func() {
		resp, err := testhttp.Do(app, fromPage(req))
		if err != nil {
			out <- answered{body: err.Error()}
			return
		}
		body, _ := io.ReadAll(resp.Body)
		out <- answered{resp.StatusCode, string(body), resp.Header}
	}()
	return out
}

// A sign-in that proved the old password, and is still under way when the
// password changes, writes no code and no session.
func TestASignInUnderWayEndsWithTheChange(t *testing.T) {
	for _, c := range []struct{ kind, at string }{
		{"code", "oidc.grantRow"},
		{"login", "sessions.register"},
	} {
		s := twoBrowsers(t)
		app, db := holding(s.db)
		params := loginParams("conf", "openid")
		params["password"] = "old correct horse"
		params["codeChallenge"] = pkce.Challenge("verifier-abcdefghijklmnopqrstuvwxyz-0123456789")
		params["codeChallengeMethod"] = "S256"
		params["type"] = c.kind

		arrived, release := db.hold(c.at, 1)
		answer := send(app, jsonReq("POST", PathLogin, params))
		<-arrived
		if _, env := putPassword(t, app, s.mine, `{"oldPassword":"old correct horse","password":"Correct horse 9!"}`); env["status"] != "ok" {
			t.Fatalf("change: %v", env)
		}
		sessions, rows := aliceHolds(t, s.db)
		release()
		got := <-answer
		if decode(t, []byte(got.body))["status"] == "ok" || strings.Contains(got.header.Get("Set-Cookie"), "__Host-hanzo_session=ey") {
			t.Errorf("%s: %d %s", c.kind, got.status, got.body)
		}
		if after, afterRows := aliceHolds(t, s.db); after != sessions || afterRows != rows {
			t.Errorf("%s: sessions %d->%d, token rows %d->%d", c.kind, sessions, after, rows, afterRows)
		}
	}
}

// The same for a rotation: held before it takes its rows, it rotates nothing.
func TestARefreshUnderWayEndsWithTheChange(t *testing.T) {
	s := twoBrowsers(t)
	app, db := holding(s.db)
	arrived, release := db.hold("oidc.refresh", 1)
	answer := send(app, formReq("POST", PathToken, url.Values{"grant_type": {"refresh_token"}, "client_id": {"conf"}, "refresh_token": {s.refreshToken}}))
	<-arrived
	if _, env := putPassword(t, app, s.mine, `{"oldPassword":"old correct horse","password":"Correct horse 9!"}`); env["status"] != "ok" {
		t.Fatalf("change: %v", env)
	}
	_, rows := aliceHolds(t, s.db)
	release()
	if got := <-answer; got.status != 400 || !strings.Contains(got.body, "invalid_grant") {
		t.Errorf("%d %s", got.status, got.body)
	}
	if _, after := aliceHolds(t, s.db); after != rows {
		t.Errorf("token rows %d->%d", rows, after)
	}
}

// signinCode is a code for alice from a password sign-in.
func signinCode(t *testing.T, app *zip.App) string {
	t.Helper()
	params := loginParams("conf", "openid")
	params["password"] = "old correct horse"
	params["codeChallenge"] = pkce.Challenge("verifier-abcdefghijklmnopqrstuvwxyz-0123456789")
	params["codeChallengeMethod"] = "S256"
	code, _, _ := loginForCode(t, app, params)
	return code
}

// One code opens one session, however many ask for it at once.
func TestTwoSigninsWithOneCode(t *testing.T) {
	s := twoBrowsers(t)
	app, db := holding(s.db)
	code := signinCode(t, app)
	before, _ := aliceHolds(t, s.db)

	arrived, release := db.hold("oidc.signinHandler", 2)
	a := send(app, formReqNoBody("POST", PathSignin+"?code="+code))
	b := send(app, formReqNoBody("POST", PathSignin+"?code="+code))
	<-arrived
	<-arrived
	release()

	signed := 0
	for _, got := range []answered{<-a, <-b} {
		switch {
		case got.status == 200 && decode(t, []byte(got.body))["status"] == "ok":
			signed++
		case !strings.Contains(got.body, "invalid or expired"):
			t.Errorf("the other: %d %s", got.status, got.body)
		}
	}
	if after, _ := aliceHolds(t, s.db); signed != 1 || after != before+1 {
		t.Errorf("signed in %d times, sessions %d->%d", signed, before, after)
	}
}

// A code whose session was not written is not spent.
func TestSigninNotAnswered(t *testing.T) {
	s := twoBrowsers(t)
	app, db := faulty(s.db)
	code := signinCode(t, app)
	for _, f := range []struct {
		kind   string
		err    error
		status int
	}{
		{"sessions", readOnly{}, 503},
		{"tokens", readOnly{}, 503},
		{"sessions", fmt.Errorf("%w: secret text", orm.ErrUnconfirmed), 504},
	} {
		db.FailWrite(f.kind, f.err)
		resp, body := do(t, app, fromPage(formReqNoBody("POST", PathSignin+"?code="+code)))
		db.FailWrite(f.kind, nil)
		retry := resp.Header.Get("Retry-After")
		if resp.StatusCode != f.status || (retry != "") != (f.status == 503) || strings.Contains(string(body), "secret text") {
			t.Errorf("%s %v: %d Retry-After=%q %s", f.kind, f.err, resp.StatusCode, retry, body)
		}
	}
	if _, body := do(t, app, fromPage(formReqNoBody("POST", PathSignin+"?code="+code))); decode(t, body)["status"] != "ok" {
		t.Errorf("the code was spent: %s", body)
	}
}

// A sign-in held for its second factor, or for a new password, ends with the
// password it proved.
func TestAParkedSignInEndsWithAReset(t *testing.T) {
	db := openTestDB(t)
	app := newApp(t, db)
	seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
	secret := enrolled(t, db, "alice", "old correct horse")
	seedUser(t, db, "bob", "bob@hanzo.ai", "old correct horse")
	bob, err := store.GetUserByName(context.Background(), db, "hanzo", "bob")
	if err != nil {
		t.Fatal(err)
	}
	bob.NeedUpdatePassword = true
	if err := bob.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	signin := func(name string) string {
		params := loginParams("conf", "openid")
		params["username"], params["password"] = name, "old correct horse"
		params["codeChallenge"] = pkce.Challenge("verifier-abcdefghijklmnopqrstuvwxyz-0123456789")
		params["codeChallengeMethod"] = "S256"
		resp, _ := do(t, app, jsonReq("POST", PathLogin, params))
		return challengeOf(t, resp)
	}
	reset := func(name string) {
		u, err := store.GetUserByName(context.Background(), db, "hanzo", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := users.New(db).Update(context.Background(), &users.UpdateInput{User: *u, Password: "Correct horse 9!"}); err != nil {
			t.Fatal(err)
		}
	}

	factorHeld, passwordHeld := signin("alice"), signin("bob")
	reset("alice")
	reset("bob")
	rows := tokens(t, db)

	req := jsonReq("POST", PathLogin, map[string]string{"passcode": passcode(t, secret), "mfaType": factor.App})
	req.AddCookie(&http.Cookie{Name: challengeCookie, Value: factorHeld})
	if resp, body := do(t, app, req); decode(t, body)["status"] == "ok" {
		t.Errorf("second factor after a reset: %d %s", resp.StatusCode, body)
	}
	if _, env := putPassword(t, app, "", `{"challenge":"`+passwordHeld+`","password":"Another horse 9!"}`); env["status"] == "ok" {
		t.Errorf("a new password on a sign-in from before the reset: %v", env)
	}
	if n := tokens(t, db); n != rows {
		t.Errorf("token rows %d->%d", rows, n)
	}
}

// A sign-in through another provider that is under way when the account ends its
// sign-ins writes no code and no session.
func TestAProviderSignInUnderWayEndsWithAReset(t *testing.T) {
	app, rows := newServer(t)
	seedApp(t, rows, appOpts{clientID: "webapp", signup: true, redirectURIs: []string{testRedirect}})
	m := newMockOIDC(t, fedGoogleCID)
	seedOIDCProvider(t, rows, "webapp", m)
	signin := func(app *zip.App) (state, cookie string) {
		q, cookie := beginAuthorize(t, app, "webapp", fedProvGoogle)
		m.mu.Lock()
		m.nonce = q.Get("nonce")
		m.mu.Unlock()
		return q.Get("state"), cookie
	}
	state, cookie := signin(app)
	requireRedirect(t, callback(t, app, state, "idp-code-1", cookie), testRedirect)
	users1, err := orm.TypedQuery[schema.User](rows).GetAll(context.Background())
	if err != nil || len(users1) != 1 {
		t.Fatalf("accounts: %d %v", len(users1), err)
	}
	who := users1[0]
	held := func() (sessions, tokens int) {
		ss, err := orm.TypedQuery[schema.Session](rows).Filter("Name=", who.Name).GetAll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			sessions += len(s.SessionId)
		}
		n, err := orm.TypedQuery[schema.Token](rows).Count(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return sessions, n
	}

	gated, db := holding(rows)
	state, cookie = signin(gated)
	arrived, release := db.hold("oidc.federationMint", 1)
	done := make(chan *http.Response, 1)
	go func() { done <- callback(t, gated, state, "idp-code-2", cookie) }()
	select {
	case <-arrived:
	case resp := <-done:
		t.Fatalf("the code was written without holding the account: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if err := rows.RunInTransaction(context.Background(), func(tx orm.DB) error {
		return store.Void(context.Background(), tx, who.Owner, who.Name, "", users.Act(context.Background(), who.Owner, "password reset"))
	}); err != nil {
		t.Fatal(err)
	}
	sessionsBefore, tokensBefore := held()
	release()
	resp := <-done
	if loc := mustQuery(t, resp.Header.Get("Location")); loc.Get("code") != "" || loc.Get("error") != "access_denied" {
		t.Errorf("%d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if s, n := held(); s != sessionsBefore || n != tokensBefore {
		t.Errorf("sessions %d->%d, token rows %d->%d", sessionsBefore, s, tokensBefore, n)
	}
}

// A link a provider sign-in was about to write is refused with it: no code, no
// session and no link.
func TestAProviderLinkUnderWayEndsWithAReset(t *testing.T) {
	ctx := context.Background()
	_, rows := newServer(t)
	seedApp(t, rows, appOpts{clientID: "webapp", redirectURIs: []string{testRedirect}})
	seedUser(t, rows, "alice", "alice@example.com", "pw")
	u := userRow(t, rows, "alice")
	u.EmailVerified = true
	if err := u.UpdateCtx(ctx); err != nil {
		t.Fatal(err)
	}
	m := newMockOIDC(t, fedGoogleCID)
	seedOIDCProvider(t, rows, "webapp", m)
	gated, db := holding(rows)
	q, cookie := beginAuthorize(t, gated, "webapp", fedProvGoogle)
	m.mu.Lock()
	m.nonce = q.Get("nonce")
	m.mu.Unlock()
	arrived, release := db.hold("oidc.federationMint", 1)
	done := make(chan *http.Response, 1)
	go func() { done <- callback(t, gated, q.Get("state"), "idp-code", cookie) }()
	select {
	case <-arrived:
	case resp := <-done:
		t.Fatalf("not held: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if err := rows.RunInTransaction(ctx, func(tx orm.DB) error {
		return store.Void(ctx, tx, "hanzo", "alice", "", users.Act(ctx, "hanzo", "password reset"))
	}); err != nil {
		t.Fatal(err)
	}
	sessions, tokens := aliceHolds(t, rows)
	release()
	resp := <-done
	if loc := mustQuery(t, resp.Header.Get("Location")); loc.Get("code") != "" || loc.Get("error") != "access_denied" {
		t.Errorf("%d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if s, n := aliceHolds(t, rows); s != sessions || n != tokens {
		t.Errorf("sessions %d->%d, token rows %d->%d", sessions, s, tokens, n)
	}
	if after := userRow(t, rows, "alice"); after.Google != "" {
		t.Errorf("the refused sign-in left the account linked to %q", after.Google)
	}
}
