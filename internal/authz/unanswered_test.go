package authz_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"lux.network/crypto/pq/mldsa/mldsa65"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const (
	gated    = "/v1/iam/users?owner=hanzo"
	userinfo = "/v1/iam/oauth/userinfo"
	sshCert  = "/v1/iam/ssh/certificate"
)

type answer struct {
	status     int
	retryAfter string
	body       map[string]any
}

// faulty is the harness's router over a store whose reads can be refused.
func faulty(t *testing.T) (*harness, *faultdb.DB, func(method, path, authorization string) answer) {
	t.Helper()
	h := newHarness(t)
	db := &faultdb.DB{DB: h.db}
	app := zip.New(zip.Config{AppName: "authz-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(app, db)
	if err := app.Build(); err != nil {
		t.Fatalf("build: %v", err)
	}
	return h, db, func(method, path, authorization string) answer {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.Host = "hanzo.id"
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := testhttp.Do(app, req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		a := answer{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
		_ = json.Unmarshal(raw, &a.body)
		return a
	}
}

func (a answer) unavailable(t *testing.T, what string) {
	t.Helper()
	code := a.body["code"]
	if code == nil {
		code = a.body["error"]
	}
	if a.status != 503 || a.retryAfter == "" || code != "temporarily_unavailable" {
		t.Errorf("%s: %d Retry-After %q %v, want 503 temporarily_unavailable", what, a.status, a.retryAfter, a.body)
	}
}

func basicAuth(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

// grant records the row a live access token has, which userinfo asks for.
func (h *harness) grant(t *testing.T, access string) {
	t.Helper()
	sum := sha256.Sum256([]byte(access))
	row := &schema.Token{Owner: "admin", Name: hex.EncodeToString(sum[:8]), AccessTokenHash: hex.EncodeToString(sum[:])}
	if err := store.PersistToken(context.Background(), h.db, row); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) impersonating(t *testing.T, operator, person string) string {
	t.Helper()
	return signRS256(t, h.key, signingKid, map[string]any{
		"tokenType": "access-token", "iss": "https://hanzo.id", "aud": "hanzo-test",
		"sub": "hanzo/" + person, "imp": true,
		"act": map[string]any{"sub": "admin/" + operator, "owner": "admin", "name": operator},
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": future(),
	})
}

// A read the store does not answer is 503, however the caller signed in: never
// 401, and never a principal made of what was left.
func TestAStoreThatDoesNotAnswerIsUnavailable(t *testing.T) {
	h, db, do := faulty(t)
	seedAppRow(t, h.db, "admin", "console", "s3cret", signingKid)
	person := "Bearer " + h.token(t, "hanzo/boss")
	machine := "Bearer " + h.token(t, "admin/console")
	operator := "Bearer " + h.impersonating(t, "root", "alice")
	basic := basicAuth("console", "s3cret")

	for _, failure := range []error{errors.New("store down"), context.DeadlineExceeded} {
		for _, c := range []struct {
			name, method, path, auth, kind, value string
			spare                                 int
		}{
			{"bearer, signing key", "GET", gated, person, "cert", "", 0},
			{"bearer, subject", "GET", gated, person, "user", "boss", 0},
			{"bearer, subject at the second read", "GET", gated, person, "user", "boss", 1},
			{"bearer, application subject", "GET", gated, machine, "application", "console", 0},
			{"basic, client", "GET", gated, basic, "application", "console", 0},
			{"impersonated, operator", "GET", gated, operator, "user", "root", 0},
			{"userinfo, signing key", "GET", userinfo, person, "cert", "", 0},
			{"ssh certificate, second check", "POST", sshCert, person, "cert", "", 1},
		} {
			if c.path == userinfo {
				h.grant(t, c.auth[len("Bearer "):])
			}
			db.Fail(c.kind, c.value, c.spare, failure)
			got := do(c.method, c.path, c.auth)
			if db.Failed() == 0 {
				t.Errorf("%s: the store was never refused", c.name)
			}
			got.unavailable(t, c.name+" ("+failure.Error()+")")
		}
	}
}

// What the store did answer is what it was before.
func TestAnAnsweredStoreRefusesAsBefore(t *testing.T) {
	h, db, do := faulty(t)
	seedAppRow(t, h.db, "admin", "console", "s3cret", signingKid)
	_, other, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	forged := signRS256(t, other, signingKid, map[string]any{
		"tokenType": "access-token", "iss": "https://hanzo.id", "aud": "hanzo-test", "sub": "hanzo/boss", "exp": future(),
	})
	for name, auth := range map[string]string{
		"revoked":               "Bearer " + h.token(t, "hanzo/ghost"),
		"wrong key":             "Bearer " + forged,
		"expired":               "Bearer " + h.mint(t, "hanzo/boss", time.Now().Add(-time.Hour)),
		"operator row missing":  "Bearer " + h.impersonating(t, "nobody", "alice"),
		"operator not a sudoer": "Bearer " + h.impersonating(t, "nobody", "boss"),
		"wrong secret":          basicAuth("console", "wrong"),
		"unknown client":        basicAuth("nobody", "s3cret"),
		"impersonated, nobody":  "Bearer " + h.impersonating(t, "root", "nobody"),
		"no credential":         "",
		"not a token":           "Bearer nonsense",
	} {
		db.Fail("", "", 0, nil)
		if got := do("GET", gated, auth); got.status != 401 {
			t.Errorf("%s: %d %v, want 401", name, got.status, got.body)
		}
	}
	// A subject with no row is still org-only, not an error.
	if got := do("GET", gated, "Bearer "+h.token(t, "hanzo/nobody")); got.status != 403 {
		t.Errorf("row missing: %d %v, want 403", got.status, got.body)
	}
}

// Memberships that are not answered end the request there, the home organization
// included: the route would ask the same store and wait for it again.
func TestUnreadMembershipsEndTheRequest(t *testing.T) {
	h, db, do := faulty(t)
	db.Fail("membership", "", 0, errors.New("store down"))
	if got := do("GET", gated, "Bearer "+h.token(t, "hanzo/boss")); got.status != 503 || db.Failed() != 1 {
		t.Errorf("own organization: %d, %d reads refused", got.status, db.Failed())
	}
}
