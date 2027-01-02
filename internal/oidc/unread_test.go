package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	iamstore "hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
)

// The store is read up to some point of a request and not after it, as when it
// stops answering part way. Wherever that point is, userinfo, the key set, the
// sign-in page's request, a password sign-in, the password grant and a device
// start answer 503 and Retry-After, and ask nothing more.
func TestAnUnansweredReadIsA503AndTheLastRead(t *testing.T) {
	good, store := newServer(t)
	seedApp(t, store, appOpts{platform: true, clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, store, "alice", "alice@hanzo.ai", "pw")
	seedApp(t, store, appOpts{platform: true, clientID: "tv", grants: []string{deviceGrant}})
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
				// userinfo issues its final two independent reads (memberships and
				// wallets) concurrently, so both in-flight reads can observe the same
				// outage; no further read may run afterwards.
				maxFailed := 1
				if name == "userinfo" {
					maxFailed = 2
				}
				if db.Failed() > maxFailed {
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

// The page a posted request is answered with carries the request again, escaped,
// and never a secret.
func TestTheTryAgainPageHoldsNoSecret(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "unread", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	page := func(extra url.Values) string {
		t.Helper()
		form := url.Values{"client_id": {"conf"}, "redirect_uri": {testRedirect}, "response_type": {"code"}, "state": {`"><script>x('y')</script>`}}
		for k, v := range extra {
			form[k] = v
		}
		db.Fail("", "", 0, errors.New("read timed out"))
		resp, body := do(t, app, navigate(formReq("POST", PathAuthorize, form)))
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
		return string(body)
	}
	if body := page(nil); !strings.Contains(body, `value="&#34;&gt;&lt;script&gt;x(&#39;y&#39;)&lt;/script&gt;"`) || strings.Contains(body, "<script") {
		t.Errorf("the value is not escaped: %s", body)
	}
	for _, name := range []string{"client_secret", "password", "id_token_hint", "code"} {
		if body := page(url.Values{name: {"hush-hush"}}); strings.Contains(body, "hush-hush") || strings.Contains(body, "<form") {
			t.Errorf("%s: %s", name, body)
		}
	}
}

// A provider that cannot be read is no shorter list of ways to sign in.
func TestAnUnreadProviderIsNotAShorterList(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
	p := orm.New[schema.Provider](store)
	p.Owner, p.Name, p.Category, p.Type, p.ClientId = "admin", "provider-unread", "OAuth", "Google", "real.apps.googleusercontent.com"
	p.SetId("admin/provider-unread")
	if err := p.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	linkProvider(t, store, "conf", "provider-unread")
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "unread", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	for _, path := range []string{PathAuthMethods, PathAuthApplication} {
		db.Fail("providers", "", 0, errors.New("read timed out"))
		resp, body := do(t, app, formReqNoBody("GET", path+"?clientId=conf"))
		if db.Failed() != 1 || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != RetryAfter {
			t.Errorf("%s: %d reads failed, %d %s", path, db.Failed(), resp.StatusCode, body)
		}
	}
}

// A provider row that cannot be decoded costs its own button and nothing else.
func TestABrokenProviderRowIsLeftOut(t *testing.T) {
	_, store := newServer(t)
	seedApp(t, store, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
	for _, name := range []string{"provider-first", "provider-last"} {
		p := orm.New[schema.Provider](store)
		p.Owner, p.Name, p.Category, p.Type, p.ClientId = "admin", name, "OAuth", "Google", "real.apps.googleusercontent.com"
		if name == "provider-last" {
			p.Type, p.ClientId = "GitHub", "Iv1.0123456789abcdef"
		}
		p.ClientSecret = "shh"
		p.SetId("admin/" + name)
		if err := p.CreateCtx(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	broken := map[string]any{"owner": "admin", "name": "provider-broken", "clientId": 5}
	if _, err := store.Put(context.Background(), store.NewKey("providers", "admin/provider-broken", 0, nil), &broken); err != nil {
		t.Fatal(err)
	}
	if _, err := iamstore.GetProvider(context.Background(), store, "admin", "provider-broken"); !iamstore.Unreadable(err) {
		t.Fatalf("the row is not the broken one this test is about: %v", err)
	}
	for _, name := range []string{"provider-first", "provider-broken", "provider-last"} {
		linkProvider(t, store, "conf", name)
	}
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "unread", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	resp, body := do(t, app, formReqNoBody("GET", PathAuthMethods+"?clientId=conf"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "provider-first") || !strings.Contains(string(body), "provider-last") || strings.Contains(string(body), "provider-broken") {
		t.Errorf("auth methods: %d %s", resp.StatusCode, body)
	}
	for _, provider := range []string{"provider-last", "github"} {
		query := url.Values{"client_id": {"conf"}, "redirect_uri": {testRedirect}, "response_type": {"code"}, "state": {"s"}, "provider": {provider}}
		resp, body = do(t, app, navigate(formReqNoBody("GET", PathAuthorize+"?"+query.Encode())))
		if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "github.com") {
			t.Errorf("sign-in with %s: %d %s %s", provider, resp.StatusCode, resp.Header.Get("Location"), body)
		}
	}
	db.Fail("providers", "", 0, errors.New("read timed out"))
	if resp, body = do(t, app, formReqNoBody("GET", PathAuthMethods+"?clientId=conf")); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("silent store: %d %s", resp.StatusCode, body)
	}
}
