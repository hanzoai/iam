package oidc

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

type readOnly struct{}

func (readOnly) Error() string    { return "secret text of the database" }
func (readOnly) SQLState() string { return "25006" }

// A write that may have been made is 504 write_unconfirmed, with no Retry-After
// and never a refusal of the credential. One that was not made is 503. No answer
// repeats what the database said.
func TestAWriteNotConfirmed(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{platform: true, clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, grants: []string{"password", "client_credentials", "authorization_code"}})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	seedApp(t, store, appOpts{clientID: "tv", grants: []string{deviceGrant}})
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "unconfirmed", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	token := func(form url.Values) func() *http.Request {
		return func() *http.Request {
			form.Set("client_id", "conf")
			form.Set("client_secret", "s3cret")
			return formReq("POST", PathToken, form)
		}
	}
	signin := map[string]string{"type": "code", "application": "conf", "clientId": "conf", "redirectUri": testRedirect, "organization": "hanzo", "username": "alice", "password": "pw"}
	for name, c := range map[string]struct {
		request          func() *http.Request
		unknown, refused int
	}{
		"password grant":     {token(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"pw"}}), 504, 503},
		"client credentials": {token(url.Values{"grant_type": {"client_credentials"}}), 504, 503},
		"device start": {func() *http.Request {
			return formReq("POST", PathDevice, url.Values{"client_id": {"tv"}})
		}, 504, 503},
		// An unrecorded code is held by nobody, so the sign-in is simply tried again.
		"password sign-in": {func() *http.Request { return jsonReq("POST", PathLogin, signin) }, 503, 503},
	} {
		for _, f := range []struct {
			err    error
			status int
		}{
			{fmt.Errorf("%w: secret text of the database", orm.ErrUnconfirmed), c.unknown},
			{readOnly{}, c.refused},
		} {
			db.FailWrite("tokens", f.err)
			resp, body := do(t, app, c.request())
			retry := ""
			if f.status == 503 {
				retry = RetryAfter
			}
			if resp.StatusCode != f.status || resp.Header.Get("Retry-After") != retry {
				t.Errorf("%s, %v: %d Retry-After=%q %s", name, f.err, resp.StatusCode, resp.Header.Get("Retry-After"), body)
			}
			for _, word := range []string{"secret text", "invalid_grant", "access_denied"} {
				if strings.Contains(string(body), word) {
					t.Errorf("%s, %v: %s", name, f.err, body)
				}
			}
			if f.status == 504 && !strings.Contains(string(body), "write_unconfirmed") {
				t.Errorf("%s: %s", name, body)
			}
		}
	}

	// A silent sign-in that could not record its code tells the client to try
	// again, not that it was refused.
	db.FailWrite("tokens", nil)
	resp, body := do(t, app, jsonReq("POST", PathLogin, map[string]string{"type": "login", "application": "conf", "organization": "hanzo", "username": "alice", "password": "pw"}))
	var cookie []string
	for _, c := range resp.Cookies() {
		cookie = append(cookie, c.Name+"="+c.Value)
	}
	if len(cookie) == 0 {
		t.Fatalf("no session: %s", body)
	}
	db.FailWrite("tokens", errors.New("secret text of the database"))
	r := navigate(formReqNoBody("GET", PathAuthorize+"?"+url.Values{"client_id": {"conf"}, "redirect_uri": {testRedirect}, "response_type": {"code"}, "state": {"s"}}.Encode()))
	r.Header.Set("Cookie", strings.Join(cookie, "; "))
	resp, body = do(t, app, r)
	if to := resp.Header.Get("Location"); !strings.Contains(to, "error=temporarily_unavailable") || strings.Contains(to, "secret") {
		t.Errorf("silent authorize: %d %q %s", resp.StatusCode, to, body)
	}
}
