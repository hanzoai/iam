package oidc

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/store"
)

// A password change is one write: whichever part of it fails, none of it is
// made, and the code or the parked sign-in serves again.
func TestAFailedPasswordChangeChangesNothing(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, fails string
		parked      bool
	}{
		{"code, the code's write", "verifications", false},
		{"code, the account's write", "users", false},
		{"parked sign-in, the account's write", "users", true},
		{"parked sign-in, the challenge's write", "login_challenges", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			good, rows := recoveryServer(t)
			var proof string
			if c.parked {
				u, err := store.GetUserByName(ctx, rows, "hanzo", "alice")
				if err != nil {
					t.Fatal(err)
				}
				u.NeedUpdatePassword = true
				if err := u.UpdateCtx(ctx); err != nil {
					t.Fatal(err)
				}
				_, raw := do(t, good, jsonReq("POST", PathLogin, map[string]string{"type": "login", "application": "conf", "organization": "hanzo", "username": "alice", "password": "old correct horse"}))
				parked, _ := decode(t, raw)["data2"].(map[string]any)
				id, _ := parked["challenge"].(string)
				if id == "" {
					t.Fatalf("no parked sign-in: %s", raw)
				}
				proof = fmt.Sprintf(`"challenge":%q`, id)
			} else {
				proof = fmt.Sprintf(`"organization":"hanzo","username":"alice@hanzo.ai","code":%q`, deliveredCode(t, good, rows, "alice@hanzo.ai", "email"))
			}
			before, err := store.GetUserByName(ctx, rows, "hanzo", "alice")
			if err != nil {
				t.Fatal(err)
			}
			db := &faultdb.DB{DB: rows}
			app := zip.New(zip.Config{AppName: "spend", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
			Route(app.Group(""), db)
			body := "{" + proof + `,"password":"new correct horse"}`

			db.FailWrite(c.fails, errors.New("disk full"))
			if status, env := putPassword(t, app, "", body); status == 200 && env["status"] == "ok" {
				t.Fatalf("the write was not failed: %v", env)
			}
			after, err := store.GetUserByName(ctx, rows, "hanzo", "alice")
			if err != nil {
				t.Fatal(err)
			}
			if after.PasswordHash != before.PasswordHash || after.NeedUpdatePassword != before.NeedUpdatePassword {
				t.Fatal("part of a failed change was made")
			}
			db.FailWrite(c.fails, nil)
			if status, env := putPassword(t, app, "", body); status != 200 || env["status"] != "ok" {
				t.Fatalf("after the failure: %d %v", status, env)
			}
			if after, _ = store.GetUserByName(ctx, rows, "hanzo", "alice"); after.PasswordHash == before.PasswordHash {
				t.Fatal("the password was not changed")
			}
		})
	}
}
