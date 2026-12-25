// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"errors"
	"testing"

	"zap-proto.io/zip"

	wc "github.com/luxwallet/connect/go/walletconnect"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
)

// A signed-in caller the store could not check is 503, never treated as
// anonymous, and the challenge stays good for the retry.
func TestAnUncheckedSessionIsNotAnonymous(t *testing.T) {
	_, store := newServer(t)
	a := seed(t, store, opts{signup: true})
	_, tok := bearer(t, store, a, "hanzo", "alice")
	db := &faultdb.DB{DB: store}
	app := zip.New(zip.Config{AppName: "wallet-fault", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)

	ch := mintFor(t, app, "evm")
	msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
	headers := map[string]string{"Origin": "https://" + host, "Authorization": "Bearer " + tok}
	for _, kind := range []string{"cert", "user"} {
		db.Fail(kind, "", 0, errors.New("store down"))
		code, m := post(t, app, PathVerify, body(a, wc.ChainEVM, addr, msg, sig), headers)
		if db.Failed() == 0 || code != 503 || m["code"] != "temporarily_unavailable" {
			t.Errorf("%s: %d %v (%d reads refused)", kind, code, m, db.Failed())
		}
	}
	if n := len(wallets(t, store)); n != 0 {
		t.Fatalf("wallets = %d after unchecked requests", n)
	}

	db.Fail("", "", 0, nil)
	code, m := post(t, app, PathVerify, body(a, wc.ChainEVM, addr, msg, sig), headers)
	if got := okData(t, code, m); got != "hanzo/alice" {
		t.Fatalf("data = %q, want hanzo/alice", got)
	}
}
