// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package registry

import (
	"errors"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

// A credential the store could not be asked about is the registry's retryable
// 503, not a 401 that reads as a wrong password.
func TestToken_UncheckedCredentialIsUnavailable(t *testing.T) {
	_, store, kr := newServer(t)
	seedUser(t, store, "hanzo", "root", "correct horse", true)
	seedApp(t, store, "ci-push", "ci-secret")
	seedKeyRow(t, store, "hanzo", "dave", false, "pk-DEADBEEFdeadbeef00", "sk-DEADBEEFdeadbeef00")
	asMachine(t, store, "hanzo", "dave")

	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "registry-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	route(app.Group(""), db, func() (*keyring, error) { return kr, nil })

	for _, c := range []struct{ name, id, secret, kind, value string }{
		{"key", "dave", "sk-DEADBEEFdeadbeef00", "key", ""},
		{"key holder", "dave", "sk-DEADBEEFdeadbeef00", "user", "dave"},
		{"user", "root", "correct horse", "user", "root"},
		{"organization", "root", "correct horse", "organization", ""},
		{"service account", "ci-push", "ci-secret", "application", "ci-push"},
	} {
		db.Fail(c.kind, c.value, 0, errors.New("store down"))
		status, body, header := tokenGET(t, app, c.id, c.secret, testService, "repository:hanzo/app:pull")
		errs, _ := body["errors"].([]any)
		var code any
		if len(errs) == 1 {
			code = errs[0].(map[string]any)["code"]
		}
		if db.Failed() == 0 || status != 503 || code != "UNAVAILABLE" || header.Get("Retry-After") == "" || header.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: %d %v Retry-After %q (%d reads refused)", c.name, status, body, header.Get("Retry-After"), db.Failed())
		}
	}

	db.Fail("", "", 0, nil)
	if status, body, _ := tokenGET(t, app, "root", "wrong", testService); status != 401 {
		t.Errorf("wrong password: %d %v", status, body)
	}
	if status, body, _ := tokenGET(t, app, "nobody", "sk-NOSUCHKEY", testService); status != 401 {
		t.Errorf("unknown key: %d %v", status, body)
	}
	if status, body, _ := tokenGET(t, app, "ci-push", "ci-secret", testService); status != 200 {
		t.Errorf("healed: %d %v", status, body)
	}
}
