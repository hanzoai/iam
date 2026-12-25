package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/sessions"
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
				seedApp(t, rows, appOpts{clientID: "conf", redirectURIs: []string{testRedirect}, refreshHours: 24})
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
