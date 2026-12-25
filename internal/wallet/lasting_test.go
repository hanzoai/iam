// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	wc "github.com/luxwallet/connect/go/walletconnect"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A wallet sign-in under way links no wallet and adds no address once the
// account ends its sign-ins.
func TestNoWalletOrAddressIsLeftAfterAReset(t *testing.T) {
	// A case is one verify: the account it writes to, the function whose
	// transaction writes, its body and headers, and whether it wrote.
	type flight struct {
		rows   orm.DB
		name   string
		at     string
		body   map[string]any
		header map[string]string
		wrote  func() bool
	}
	cases := map[string]func(t *testing.T) flight{
		"a confirmed address": func(t *testing.T) flight {
			app, rows := newServer(t)
			a := seed(t, rows, opts{signup: true})
			u := orm.New[schema.User](rows)
			u.Owner, u.Name, u.Type = "hanzo", "wallet_evm_parked", "normal-user"
			u.SetId("hanzo/wallet_evm_parked")
			if err := u.CreateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
			w := orm.New[schema.Wallet](rows)
			w.Owner, w.User, w.Chain, w.Address = "hanzo", u.Name, "evm", addr
			w.SetId("wallet-parked")
			if err := w.CreateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
			const email = "parked@example.com"
			ch := mintFor(t, app, "evm")
			msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
			b := body(a, wc.ChainEVM, addr, msg, sig)
			b["method"], b["email"], b["code"] = "login", email, codeTo(t, a, email)
			return flight{rows, u.Name, "wallet.confirm", b, nil, func() bool {
				got, err := store.GetUserByName(tctx(), rows, "hanzo", u.Name)
				return err != nil || got.Email != ""
			}}
		},
		"a wallet linked to the signed-in account": func(t *testing.T) flight {
			app, rows := newServer(t)
			a := seed(t, rows, opts{name: "hanzo-id"})
			u := orm.New[schema.User](rows)
			u.Owner, u.Name, u.Type = "hanzo", "alice", "normal-user"
			u.Email, u.EmailVerified = "alice@example.com", true
			u.SetId("hanzo/alice")
			if err := u.CreateCtx(tctx()); err != nil {
				t.Fatal(err)
			}
			seedCert(t, rows)
			opener := zip.New(zip.Config{DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
			opener.Raw(http.MethodPost, "/open", func(c *zip.Ctx) error {
				return sessions.Open(c.Context(), c.Fiber(), rows, "hanzo", "alice", a.Name, true)
			})
			req := httptest.NewRequest("POST", "/open", nil)
			req.Host = host
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err := testhttp.Do(opener, req)
			if err != nil {
				t.Fatal(err)
			}
			cookie := ""
			for _, ck := range resp.Cookies() {
				if ck.Name == sessions.CookieName {
					cookie = ck.Name + "=" + ck.Value
				}
			}
			ch := mintFor(t, app, "evm")
			msg, sig := signWith(t, signer(t), ch, wc.ChainEVM, addr)
			b := body(a, wc.ChainEVM, addr, msg, sig)
			b["method"] = "login"
			header := map[string]string{"Origin": "https://" + host, "Sec-Fetch-Site": "same-origin", "Cookie": cookie}
			return flight{rows, u.Name, "wallet.resolve", b, header, func() bool {
				return len(wallets(t, rows)) != 0
			}}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			db := &faultdb.Held{DB: f.rows}
			app := zip.New(zip.Config{AppName: "held", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
			Route(app.Group(""), db)
			arrived, release := db.Hold(f.at, 1)
			done := make(chan int, 1)
			go func() {
				status, _ := post(t, app, PathVerify, f.body, f.header)
				done <- status
			}()
			select {
			case <-arrived:
			case status := <-done:
				t.Fatalf("the request opened no transaction under %s: %d", f.at, status)
			}
			ctx := context.Background()
			if err := f.rows.RunInTransaction(ctx, func(tx orm.DB) error {
				return store.Void(ctx, tx, "hanzo", f.name, "", store.Act{Org: "hanzo"})
			}); err != nil {
				t.Fatal(err)
			}
			release()
			if status := <-done; status == http.StatusOK {
				t.Error("signed in")
			}
			if f.wrote() {
				t.Error("written after the account ended its sign-ins")
			}
		})
	}
}
