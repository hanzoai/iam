// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

// An actor_token the store could not be asked about is 503, not an invalid grant.
func TestAnUncheckedActorTokenIsUnavailable(t *testing.T) {
	_, store := delegationServer(t)
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "delegate-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	actor := ownToken(t, app, cloudID, cloudSecret)

	for _, kind := range []string{"cert", "token"} {
		db.Fail(kind, "", 0, errors.New("store down"))
		status, body := exchange(t, app, cloudID, cloudSecret, ask(actor, nil))
		if db.Failed() == 0 || status != 503 || body["error"] != "temporarily_unavailable" {
			t.Errorf("%s: %d %v (%d reads refused)", kind, status, body, db.Failed())
		}
	}

	db.Fail("", "", 0, nil)
	if status, body := exchange(t, app, cloudID, cloudSecret, ask("not-a-token", nil)); status != 400 || body["error"] != "invalid_grant" {
		t.Errorf("bad actor_token: %d %v", status, body)
	}
	if status, body := exchange(t, app, cloudID, cloudSecret, ask(actor, nil)); status != 200 {
		t.Errorf("healed: %d %v", status, body)
	}
}
