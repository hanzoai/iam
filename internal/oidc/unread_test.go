package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

// The store is read up to some point of a request and not after it, as when it
// stops answering part way. Wherever that point is, userinfo, the key set, the
// sign-in page's request, a password sign-in, the password grant and a device
// start answer 503 and Retry-After, and ask nothing more.
func TestAnUnansweredReadIsA503AndTheLastRead(t *testing.T) {
	good, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	seedApp(t, store, appOpts{clientID: "tv", grants: []string{deviceGrant}})
	_, body := do(t, good, formReq("POST", PathToken, url.Values{"grant_type": {"password"}, "client_id": {"conf"}, "client_secret": {"s3cret"}, "username": {"alice"}, "password": {"pw"}, "scope": {"openid profile"}}))
	access, _ := decode(t, body)["access_token"].(string)
	signin := map[string]string{"type": "login", "application": "conf", "organization": "hanzo", "username": "alice", "password": "pw"}
	resp, body := do(t, good, jsonReq("POST", PathLogin, signin))
	var cookie []string
	for _, c := range resp.Cookies() {
		cookie = append(cookie, c.Name+"="+c.Value)
	}
	if access == "" || len(cookie) == 0 {
		t.Fatalf("no token or session: %s", body)
	}

	query := "?" + url.Values{"client_id": {"conf"}, "redirect_uri": {testRedirect}, "response_type": {"code"}, "state": {"s"}}.Encode()
	byEmail := map[string]string{"type": "code", "application": "conf", "clientId": "conf", "redirectUri": testRedirect, "organization": "hanzo", "username": "alice@hanzo.ai", "password": "pw"}
	for name, request := range map[string]func() *http.Request{
		"userinfo": func() *http.Request {
			r := formReqNoBody("GET", PathUserInfo)
			r.Header.Set("Authorization", "Bearer "+access)
			return r
		},
		"key set":   func() *http.Request { return formReqNoBody("GET", PathJWKS) },
		"authorize": func() *http.Request { return navigate(formReqNoBody("GET", PathAuthorize+query)) },
		"authorize with a session": func() *http.Request {
			r := navigate(formReqNoBody("GET", PathAuthorize+query))
			r.Header.Set("Cookie", strings.Join(cookie, "; "))
			return r
		},
		"password sign-in": func() *http.Request { return jsonReq("POST", PathLogin, signin) },
		"password grant": func() *http.Request {
			return formReq("POST", PathToken, url.Values{"grant_type": {"password"}, "client_id": {"conf"}, "client_secret": {"s3cret"}, "username": {"alice"}, "password": {"pw"}})
		},
		"device start": func() *http.Request {
			devicePurged.Store(0)
			return formReq("POST", PathDevice, url.Values{"client_id": {"tv"}})
		},
		"password sign-in by address": func() *http.Request { return jsonReq("POST", PathLogin, byEmail) },
	} {
		t.Run(name, func(t *testing.T) {
			db := &faultdb.DB{DB: store}
			refused := 0
			for after := 0; after < 40; after++ {
				// A fresh server each time: nothing is held from the request before.
				app := zip.New(zip.Config{AppName: "unread", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
				Route(app.Group(""), db)
				db.Fail("", "", after, errors.New("read timed out"))
				resp, body := do(t, app, request())
				if db.Failed() == 0 {
					break
				}
				refused++
				if db.Failed() > 1 {
					t.Errorf("after %d reads: %d more were asked and not answered", after, db.Failed())
				}
				// The last reads of a request may only add to an answer: the wallets.
				// So may the ones a password sign-in makes for its session, once its
				// code is minted and returned.
				if resp.StatusCode == http.StatusOK && (name == "userinfo" || name == "password grant" ||
					strings.HasPrefix(name, "password") && strings.Contains(string(body), `"status":"ok"`)) {
					continue
				}
				if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != RetryAfter {
					t.Errorf("after %d reads: %d Retry-After=%q %.200s", after, resp.StatusCode, resp.Header.Get("Retry-After"), body)
				}
			}
			if refused == 0 {
				t.Error("the request read nothing")
			}
		})
	}
}
