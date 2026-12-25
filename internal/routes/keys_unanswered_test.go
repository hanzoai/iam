// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package routes_test

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/testhttp"
)

// A key the store could not be asked about is 503, which the caller does not
// remember. A key that is not there is answered as before.
func TestAKeyTheStoreCannotBeAskedAboutIsUnavailable(t *testing.T) {
	h := newHarness(t)
	keyFixtures(t, h)
	db := &faultdb.DB{DB: h.db}
	app := zip.New(zip.Config{AppName: "keys-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(app, db)
	if err := app.Build(); err != nil {
		t.Fatal(err)
	}
	ask := func(key string) (int, string) {
		t.Helper()
		req := httptest.NewRequest("GET", principalDoor+key, nil)
		req.Host = "hanzo.id"
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(resolverApp+":"+svcSecret)))
		resp, err := testhttp.Do(app, req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for name, read := range map[string]struct{ kind, value string }{
		"key": {"key", ""}, "holder": {"user", "keyuser"}, "resolver's own client": {"application", resolverApp},
	} {
		db.Fail(read.kind, read.value, 0, errors.New("store down"))
		status, body := ask(projSK)
		if status != 503 || !strings.Contains(body, "temporarily_unavailable") || db.Failed() == 0 {
			t.Errorf("%s: %d %s (%d reads refused)", name, status, body, db.Failed())
		}
	}
	db.Fail("", "", 0, nil)
	if status, body := ask("sk-live-NOSUCHKEY"); status != 400 || !strings.Contains(body, `"code":"key_unknown"`) {
		t.Errorf("unknown key: %d %s", status, body)
	}
	if status, body := ask(projSK); status != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("good key: %d %s", status, body)
	}
}
