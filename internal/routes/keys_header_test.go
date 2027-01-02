package routes_test

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// The key a service asks about arrives in a header, so no address carries it, and
// no cache may keep the answer: every key shares one address.
func TestAKeyIsAskedAboutInAHeader(t *testing.T) {
	h := newHarness(t)
	keyFixtures(t, h)
	ask := func(path, key, client, secret string) (int, string) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = "hanzo.id"
		req.SetBasicAuth(client, secret)
		req.Header.Set("X-Access-Key", key)
		return h.do(t, req)
	}
	if status, body := ask("/v1/iam/keys/principal", projSK, resolverApp, svcSecret); status != 200 || !strings.Contains(body, "keyuser") {
		t.Errorf("secret key: %d %s", status, body)
	}
	if _, body := ask("/v1/iam/keys/principal", projSK, otherApp, svcSecret); strings.Contains(body, "keyuser") {
		t.Errorf("a client without the capability got %s", body)
	}
	if _, body := ask("/v1/iam/keys/principal", "", resolverApp, svcSecret); strings.Contains(body, `"status":"ok"`) {
		t.Errorf("no key answered %s", body)
	}
}
