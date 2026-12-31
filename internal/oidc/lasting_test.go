// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// What a request under way was about to leave on an account is not written once
// the account ends its sign-ins.
func TestNothingLastingIsLeftAfterAReset(t *testing.T) {
	// A case is one request: the store it runs on, the account it writes to, the
	// function whose transaction writes, the request, and whether it wrote.
	type flight struct {
		rows        orm.DB
		owner, name string
		at          string
		send        func(app *zip.App)
		wrote       func() bool
	}
	cases := map[string]func(t *testing.T) flight{
		"a passkey": func(t *testing.T) flight {
			app, rows, cookie := passkeyServer(t)
			a := newAuthenticator(t)
			challenge, held := begin(t, app, PathWebauthnRegisterBegin, cookie)
			answer := a.attest(t, challenge, attested)
			return flight{rows, "hanzo", "alice", "oidc.registerFinish",
				func(app *zip.App) { finish(t, app, PathWebauthnRegisterFinish, held, answer) },
				func() bool {
					n, err := orm.TypedQuery[schema.WebauthnCredential](rows).Count(context.Background())
					return err != nil || n != 0
				}}
		},
		"a remembered device": func(t *testing.T) flight {
			app, rows := newServer(t)
			seedApp(t, rows, appOpts{platform: true, clientID: "hanzo-app", secret: "s3cret"})
			secret := enrolled(t, rows, "alice", "pw")
			login := map[string]string{"organization": "hanzo", "username": "alice", "password": "pw", "type": "code", "clientId": "hanzo-app"}
			resp, _ := do(t, app, jsonReq("POST", PathLogin, login))
			second := map[string]any{"type": "code", "clientId": "hanzo-app", "challenge": challengeOf(t, resp),
				"mfaType": factor.App, "passcode": passcode(t, secret), "enableMfaRemember": true}
			return flight{rows, "hanzo", "alice", "oidc.remember",
				func(app *zip.App) { do(t, app, jsonReq("POST", PathLogin, second)) },
				func() bool { return userRow(t, rows, "alice").MfaRememberDigest != "" }}
		},
		"an added address": func(t *testing.T) flight {
			app, rows, a, sent := addressServer(t)
			u := walletMade(t, rows, a, "wallet_evm_0123456789abcdef")
			body := addBody(phoneSent, codeTo(t, app, sent, "phone", phoneSent))
			token := bearerOf(t, rows, a, u, nil)
			return flight{rows, u.Owner, u.Name, "oidc.putAddressHandler",
				func(app *zip.App) { putAddress(t, app, token, body) },
				func() bool { return row(t, rows, u).Phone != "" }}
		},
		"a provider link asked for by a signed-in person": func(t *testing.T) flight {
			app, rows := newServer(t)
			seedApp(t, rows, appOpts{platform: true, clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})
			seedUser(t, rows, "alice", "alice@hanzo.ai", "pw")
			m := newMockOIDC(t, fedGoogleCID)
			linkable(t, rows, m)
			q, bind := start(t, app, m, "", sessionCookieFor(t, app))
			return flight{rows, "hanzo", "alice", "oidc.fedAttachRedirect",
				func(app *zip.App) { callback(t, app, q.Get("state"), "idp-code", bind) },
				func() bool { return userRow(t, rows, "alice").Google != "" }}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			app, db := holding(f.rows)
			arrived, release := db.Hold(f.at, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.send(app)
			}()
			select {
			case <-arrived:
			case <-done:
				t.Fatalf("the request opened no transaction under %s", f.at)
			}
			ctx := context.Background()
			if err := f.rows.RunInTransaction(ctx, func(tx orm.DB) error {
				return store.Void(ctx, tx, f.owner, f.name, "", users.Act(ctx, f.owner, "password reset"))
			}); err != nil {
				t.Fatal(err)
			}
			release()
			<-done
			if f.wrote() {
				t.Error("written after the account ended its sign-ins")
			}
		})
	}
}
