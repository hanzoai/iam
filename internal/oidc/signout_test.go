package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
)

// A sign-out the server cannot finish clears the browser and says so; it is
// never answered as done.
func TestAnUnfinishedSignoutIsNotAnsweredAsDone(t *testing.T) {
	down := errors.New("connection refused")
	for name, fail := range map[string]func(db *faultdb.DB){
		"the session's write": func(db *faultdb.DB) { db.FailWrite("sessions", down) },
		"the token's delete":  func(db *faultdb.DB) { db.FailWrite("tokens", down) },
		"the tokens' read":    func(db *faultdb.DB) { db.Fail("tokens", "", 0, down) },
		"the cert's read":     func(db *faultdb.DB) { db.Fail("certs", "", 0, down) },
	} {
		for _, program := range []bool{true, false} {
			t.Run(name+map[bool]string{true: ", a program", false: ", a browser"}[program], func(t *testing.T) {
				good, rows := newServer(t)
				seedApp(t, rows, appOpts{platform: true, clientID: "conf", redirectURIs: []string{testRedirect}, refreshHours: 24})
				seedUser(t, rows, "alice", "alice@hanzo.ai", "pw")
				grantViaPKCE(t, good, "conf", "openid offline_access")
				cookie := signIn(t, good, "conf")
				app, db := faulty(rows)
				fail(db)

				req := navigate(formReqNoBody("GET", PathLogout))
				if program {
					req = formReq("POST", PathLogout, url.Values{})
				}
				req.Header.Set("Cookie", cookie)
				resp, body := do(t, app, req)
				if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), signoutUnfinishedMessage) {
					t.Fatalf("status %d: %s", resp.StatusCode, body)
				}
				if set := resp.Header.Get("Set-Cookie"); !strings.HasPrefix(set, sessions.CookieName+"=;") {
					t.Errorf("the cookie was not cleared: %q", set)
				}
				if html := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html"); html == program {
					t.Errorf("content type %q", resp.Header.Get("Content-Type"))
				}
			})
		}
	}
}

// What that answer says to do is true: signing in again and out ends the grants
// the unfinished sign-out left.
func TestSigningInAndOutAgainEndsWhatAnUnfinishedSignoutLeft(t *testing.T) {
	for _, kind := range []string{"tokens", "sessions"} {
		good, rows := newServer(t)
		seedApp(t, rows, appOpts{platform: true, clientID: "conf", redirectURIs: []string{testRedirect}, refreshHours: 24})
		seedUser(t, rows, "alice", "alice@hanzo.ai", "pw")
		refreshToken := grantViaPKCE(t, good, "conf", "openid offline_access")["refresh_token"].(string)
		old := signIn(t, good, "conf")
		app, db := faulty(rows)
		db.FailWrite(kind, errors.New("connection refused"))
		if resp := logout(t, app, old, "", ""); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s: status %d", kind, resp.StatusCode)
		}
		db.FailWrite(kind, nil)

		logout(t, app, signIn(t, app, "conf"), "", "")
		if n := many[schema.Token](t, rows, "User=", "hanzo/alice"); n != 0 {
			t.Errorf("%s: %d token rows left", kind, n)
		}
		if status, out := refresh(t, app, "conf", refreshToken, nil); status == 200 {
			t.Errorf("%s: the grant still renews: %v", kind, out)
		}
		t.Logf("%s: the old session cookie still resolves: %v", kind, sessionLives(t, app, old))
	}
}
