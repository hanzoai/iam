package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/pkce"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// browsers is alice signed in on two browsers, with a grant that renews, a
// delegated run and a second session cookie.
type browsers struct {
	app          *zip.App
	db           orm.DB
	mine, other  string
	refreshToken string
}

func twoBrowsers(t *testing.T) browsers {
	t.Helper()
	app, db := recoveryServer(t)
	a, err := orm.Get[schema.Application](db, "admin/conf")
	if err != nil {
		t.Fatal(err)
	}
	a.ClientSecret, a.RefreshExpireInHours = "", 24
	a.GrantTypes = []string{"authorization_code", "refresh_token"}
	if err := a.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := browsers{app: app, db: db}
	signin := func() string {
		form := url.Values{"organization": {"hanzo"}, "application": {"conf"}, "username": {"alice"}, "password": {"old correct horse"}, "type": {"login"}}
		resp, body := do(t, app, formReq("POST", PathLogin, form))
		if decode(t, body)["status"] != "ok" {
			t.Fatalf("sign-in: %s", body)
		}
		return cookieKV(resp.Header.Get("Set-Cookie"))
	}
	s.mine, s.other = signin(), signin()
	verifier := "verifier-abcdefghijklmnopqrstuvwxyz-0123456789"
	params := loginParams("conf", "openid offline_access")
	params["password"] = "old correct horse"
	params["codeChallenge"] = pkce.Challenge(verifier)
	params["codeChallengeMethod"] = "S256"
	code, _, _ := loginForCode(t, app, params)
	_, out := exchangeCode(t, app, url.Values{"code": {code}, "client_id": {"conf"}, "redirect_uri": {testRedirect}, "code_verifier": {verifier}})
	s.refreshToken, _ = out["refresh_token"].(string)
	if s.refreshToken == "" {
		t.Fatalf("no refresh token: %v", out)
	}
	run := orm.New[schema.Token](db)
	run.Owner, run.Name, run.User, run.Scope = "hanzo", "dl-run", "hanzo/alice", schema.Inference
	run.SetId("hanzo/dl-run")
	if err := run.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

// left is which of the two browsers and the grant still work. The delegated run
// is never voided.
func (s *browsers) left(t *testing.T) (mine, other, grant bool) {
	t.Helper()
	mine, other = sessionLives(t, s.app, s.mine), sessionLives(t, s.app, s.other)
	status, out := refresh(t, s.app, "conf", s.refreshToken, nil)
	if grant = status == 200; grant {
		s.refreshToken, _ = out["refresh_token"].(string)
	}
	run, err := orm.Get[schema.Token](s.db, "hanzo/dl-run")
	if err != nil {
		t.Fatal(err)
	}
	if voided, err := store.Voided(context.Background(), s.db, run); err != nil || voided {
		t.Errorf("the delegated run ended: %v", err)
	}
	return mine, other, grant
}

func TestAResetByCodeEndsEverySignIn(t *testing.T) {
	s := twoBrowsers(t)
	code := deliveredCode(t, s.app, s.db, "alice@hanzo.ai", "email")
	if _, env := putPassword(t, s.app, s.mine, `{"username":"alice@hanzo.ai","organization":"hanzo","application":"conf","code":"`+code+`","password":"Correct horse 9!"}`); env["status"] != "ok" {
		t.Fatalf("reset: %v", env)
	}
	if mine, other, grant := s.left(t); mine || other || grant {
		t.Errorf("still live: mine=%v other=%v grant=%v", mine, other, grant)
	}
}

func TestAChangeWhileSignedInKeepsThisBrowser(t *testing.T) {
	s := twoBrowsers(t)
	if _, env := putPassword(t, s.app, s.mine, `{"oldPassword":"old correct horse","password":"Correct horse 9!"}`); env["status"] != "ok" {
		t.Fatalf("change: %v", env)
	}
	if mine, other, grant := s.left(t); !mine || other || grant {
		t.Errorf("mine=%v other=%v grant=%v", mine, other, grant)
	}
}

// The password does not change while what it signed in cannot be ended.
func TestAPasswordIsNotChangedWhenSignInsCannotBeEnded(t *testing.T) {
	for _, kind := range []string{"sessions", "audit_logs"} {
		s := twoBrowsers(t)
		app, db := faulty(s.db)
		code := deliveredCode(t, app, s.db, "alice@hanzo.ai", "email")
		body := `{"username":"alice@hanzo.ai","organization":"hanzo","application":"conf","code":"` + code + `","password":"Correct horse 9!"}`
		db.FailWrite(kind, errors.New("disk full"))
		if status, env := putPassword(t, app, "", body); env["status"] == "ok" {
			t.Fatalf("%s: answered done: %d %v", kind, status, env)
		}
		db.FailWrite(kind, nil)
		if mine, other, grant := s.left(t); !mine || !other || !grant {
			t.Errorf("%s: mine=%v other=%v grant=%v", kind, mine, other, grant)
		}
		if _, env := putPassword(t, app, "", body); env["status"] != "ok" {
			t.Errorf("%s: the code was spent: %v", kind, env)
		}
	}
}

func TestAnAdminEditEndsSignInsOnlyWithAPassword(t *testing.T) {
	s := twoBrowsers(t)
	edit := func(password string) {
		t.Helper()
		u, err := store.GetUserByName(context.Background(), s.db, "hanzo", "alice")
		if err != nil {
			t.Fatal(err)
		}
		u.DisplayName = "Alice"
		if _, err := users.New(s.db).Update(context.Background(), &users.UpdateInput{User: *u, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	edit("")
	if mine, other, grant := s.left(t); !mine || !other || !grant {
		t.Errorf("a profile edit ended something: mine=%v other=%v grant=%v", mine, other, grant)
	}
	edit("Correct horse 9!")
	if mine, other, grant := s.left(t); mine || other || grant {
		t.Errorf("after an admin's new password: mine=%v other=%v grant=%v", mine, other, grant)
	}
}

// A password sent again as it already is changes nothing.
func TestTheSamePasswordSentAgainEndsNothing(t *testing.T) {
	s := twoBrowsers(t)
	u, err := store.GetUserByName(context.Background(), s.db, "hanzo", "alice")
	if err != nil {
		t.Fatal(err)
	}
	hash := u.PasswordHash
	if _, err := users.New(s.db).Update(context.Background(), &users.UpdateInput{User: *u, Password: "old correct horse"}); err != nil {
		t.Fatal(err)
	}
	if u, _ := store.GetUserByName(context.Background(), s.db, "hanzo", "alice"); u.PasswordHash != hash || u.Epoch != 0 {
		t.Errorf("the account changed: epoch %d, new hash %v", u.Epoch, u.PasswordHash != hash)
	}
	if mine, other, grant := s.left(t); !mine || !other || !grant {
		t.Errorf("mine=%v other=%v grant=%v", mine, other, grant)
	}
}

// Every grant a token row carries is refused once its account voided it, and this
// browser, whose session stays, signs its apps in again by itself.
func TestEveryReaderOfATokenRowAsksTheAccount(t *testing.T) {
	s := twoBrowsers(t)
	verifier := "verifier-abcdefghijklmnopqrstuvwxyz-0123456789"
	code := func() string {
		t.Helper()
		query := url.Values{"client_id": {"conf"}, "redirect_uri": {testRedirect}, "response_type": {"code"}, "state": {"s"},
			"scope": {"openid offline_access"}, "code_challenge": {pkce.Challenge(verifier)}, "code_challenge_method": {"S256"}, "prompt": {"none"}}
		req := navigate(formReqNoBody("GET", PathAuthorize+"?"+query.Encode()))
		req.Header.Set("Cookie", s.mine)
		resp, _ := do(t, s.app, req)
		got := mustQuery(t, resp.Header.Get("Location")).Get("code")
		if got == "" {
			t.Fatalf("no code: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		return got
	}
	redeem := func(code string) (int, map[string]any) {
		t.Helper()
		resp, out := exchangeCode(t, s.app, url.Values{"code": {code}, "client_id": {"conf"}, "redirect_uri": {testRedirect}, "code_verifier": {verifier}})
		return resp.StatusCode, out
	}
	userinfo := func(access string) int {
		t.Helper()
		req := formReqNoBody("GET", PathUserInfo)
		req.Header.Set("Authorization", "Bearer "+access)
		resp, _ := do(t, s.app, req)
		return resp.StatusCode
	}
	_, out := redeem(code())
	access, _ := out["access_token"].(string)
	if status := userinfo(access); status != 200 {
		t.Fatalf("userinfo before: %d", status)
	}
	unredeemed := code()

	if _, env := putPassword(t, s.app, s.mine, `{"oldPassword":"old correct horse","password":"Correct horse 9!"}`); env["status"] != "ok" {
		t.Fatalf("change: %v", env)
	}
	if status := userinfo(access); status != 401 {
		t.Errorf("this browser's access token: userinfo %d", status)
	}
	if status, out := redeem(unredeemed); status != 400 {
		t.Errorf("a code from before the change: %d %v", status, out)
	}
	if status, out := refresh(t, s.app, "conf", out["refresh_token"].(string), nil); status != 400 {
		t.Errorf("a refresh token from before the change: %d %v", status, out)
	}
	// An epoch is a second: what is issued within it is void too.
	time.Sleep(1100 * time.Millisecond)
	status, again := redeem(code())
	if status != 200 || userinfo(again["access_token"].(string)) != 200 {
		t.Errorf("signing in again: %d %v", status, again)
	}
}
