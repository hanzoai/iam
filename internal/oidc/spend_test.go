package oidc

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	iamstore "hanzo.ai/iam/pkg/store"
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
				u, err := iamstore.GetUserByName(ctx, rows, "hanzo", "alice")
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
			before, err := iamstore.GetUserByName(ctx, rows, "hanzo", "alice")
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
			after, err := iamstore.GetUserByName(ctx, rows, "hanzo", "alice")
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
			if after, _ = iamstore.GetUserByName(ctx, rows, "hanzo", "alice"); after.PasswordHash == before.PasswordHash {
				t.Fatal("the password was not changed")
			}
		})
	}
}

// A sign-up is one write: whichever part fails, no account is made and the code
// serves again.
func TestAFailedSignupKeepsTheCode(t *testing.T) {
	ctx := context.Background()
	for _, fails := range []string{"verifications", "users", "organizations", "keys", "memberships"} {
		t.Run(fails, func(t *testing.T) {
			good, rows := recoveryServer(t)
			a, err := orm.Get[schema.Application](rows, "admin/conf")
			if err != nil {
				t.Fatal(err)
			}
			a.EnableSignUp, a.OrgChoiceMode = true, orgChoiceCreate
			if err := a.UpdateCtx(ctx); err != nil {
				t.Fatal(err)
			}
			code := deliveredCode(t, good, rows, "carol@example.com", "email")
			db := &faultdb.DB{DB: rows}
			app := zip.New(zip.Config{AppName: "spend", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
			Route(app.Group(""), db)
			form := map[string]string{"organization": "hanzo", "application": "conf", "email": "carol@example.com", "password": "Correct horse 9!", "code": code}
			signup := func() (string, string) {
				_, raw := do(t, app, jsonReq("POST", PathSignup, form))
				env := decode(t, raw)
				status, _ := env["status"].(string)
				return status, string(raw)
			}

			db.FailWrite(fails, errors.New("disk full"))
			if status, raw := signup(); status == "ok" {
				t.Fatalf("the write was not failed: %s", raw)
			}
			if u, err := iamstore.GetUserByEmail(ctx, rows, "hanzo", "carol@example.com"); err != nil || u != nil {
				t.Fatalf("part of a failed sign-up was made: %v %v", u, err)
			}
			db.FailWrite(fails, nil)
			if status, raw := signup(); status != "ok" {
				t.Fatalf("after the failure: %s", raw)
			}
		})
	}
}
