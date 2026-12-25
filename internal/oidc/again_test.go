package oidc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
)

func faulty(rows orm.DB) (*zip.App, *faultdb.DB) {
	db := &faultdb.DB{DB: rows}
	app := zip.New(zip.Config{AppName: "again", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	return app, db
}

// signupStore is a store with one application to sign up at.
func signupStore(t *testing.T, a fullApp) orm.DB {
	t.Helper()
	_, rows := newServer(t)
	seedAppFull(t, rows, a)
	seedOrg(t, rows, a.org)
	return rows
}

// mailed is the code sent to an address.
func mailed(t *testing.T, db orm.DB, sent *fakeSender, email string) string {
	t.Helper()
	if err := otp.Issue(context.Background(), db, "hanzo", email, "", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return sent.newest(t)
}

func many[T any](t *testing.T, db orm.DB, field, value string) int {
	t.Helper()
	all, err := orm.TypedQuery[T](db).Filter(field, value).GetAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

var serialization = fmt.Errorf("%w: could not serialize access", orm.ErrSerializationFailure)

// A sign-up that meets a serialization failure, at any of its writes or at its
// commit, is run again and makes one of everything.
func TestASignupRunsAgain(t *testing.T) {
	founded := func(t *testing.T, db orm.DB, email string) {
		t.Helper()
		if n := many[schema.User](t, db, "Email=", email); n != 1 {
			t.Fatalf("%d accounts", n)
		}
		u, err := orm.TypedQuery[schema.User](db).Filter("Email=", email).First()
		if err != nil {
			t.Fatal(err)
		}
		if o, k, m := many[schema.Organization](t, db, "Name=", u.Owner), many[schema.Key](t, db, "Owner=", u.Owner), many[schema.Membership](t, db, "Org=", u.Owner); o != 1 || k != 1 || m != 1 {
			t.Errorf("in %s: %d orgs, %d keys, %d memberships", u.Owner, o, k, m)
		}
	}
	for _, at := range []string{"verifications", "users", "organizations", "keys", "memberships", faultdb.Commit} {
		t.Run("password, "+at, func(t *testing.T) {
			rows := signupStore(t, fullApp{clientID: "portal", secret: "s3cret", org: "hanzo", orgChoice: "create", signup: true})
			sent := &fakeSender{}
			bindSender(t, sent)
			app, db := faulty(rows)
			form := map[string]string{"application": "portal", "organization": "hanzo", "email": "carol@example.com", "password": invitePassword, "code": mailed(t, rows, sent, "carol@example.com")}
			db.FailOnce(at, serialization)
			status, env := signupReq(t, app, form)
			if status != 200 || env["status"] != "ok" || db.Waiting() {
				t.Fatalf("%d %v, waiting=%v", status, env, db.Waiting())
			}
			founded(t, rows, "carol@example.com")
		})
		t.Run("code, "+at, func(t *testing.T) {
			_, rows, sent := codeSignupServer(t, true)
			app, db := faulty(rows)
			code := sentCode(t, app, sent, "grace@example.com")
			db.FailOnce(at, serialization)
			if m := codeLoginReq(t, app, "grace@example.com", code, accepted); m["status"] != "ok" || db.Waiting() {
				t.Fatalf("%v, waiting=%v", m, db.Waiting())
			}
			founded(t, rows, "grace@example.com")
		})
	}
	for _, at := range []string{"verifications", "invitations", "users", faultdb.Commit} {
		t.Run("invited, "+at, func(t *testing.T) {
			rows := signupStore(t, fullApp{clientID: "portal", secret: "s3cret", org: "hanzo", shared: true, signup: true})
			seedOrg(t, rows, "acme")
			seedInvite(t, rows, schema.Invitation{Owner: "acme", Name: "team", Code: "acme-7f3k", Quota: 2, State: "Active"})
			sent := &fakeSender{}
			bindSender(t, sent)
			app, db := faulty(rows)
			form := map[string]string{"application": "portal", "organization": "acme", "invitationCode": "acme-7f3k", "username": "bob", "email": "bob@example.com", "password": invitePassword, "code": mailed(t, rows, sent, "bob@example.com")}
			db.FailOnce(at, serialization)
			status, env := signupReq(t, app, form)
			if status != 200 || env["status"] != "ok" || db.Waiting() {
				t.Fatalf("%d %v, waiting=%v", status, env, db.Waiting())
			}
			if n, seats := many[schema.User](t, rows, "Email=", "bob@example.com"), inviteOf(t, rows, "acme", "team").UsedCount; n != 1 || seats != 1 {
				t.Errorf("%d accounts, %d seats", n, seats)
			}
		})
	}
}

// An onboarding that meets one is run again too, and shows the key it made.
func TestAnOnboardRunsAgain(t *testing.T) {
	for _, at := range []string{"organizations", "keys", "memberships", faultdb.Commit} {
		t.Run(at, func(t *testing.T) {
			good, rows := newServer(t)
			seedOrg(t, rows, "hanzo")
			seedUser(t, rows, "hanzo", "dana@hanzo.ai", "pw")
			cookie := founder(t, good, rows, "hanzo", "dana@hanzo.ai")
			app, db := faulty(rows)
			db.FailOnce(at, serialization)
			resp, env := onboardAs(t, app, cookie, "danaco")
			if resp.StatusCode != 200 || env["accessSecret"] == nil || db.Waiting() {
				t.Fatalf("%d %v, waiting=%v", resp.StatusCode, env, db.Waiting())
			}
			if o, k := many[schema.Organization](t, rows, "Name=", "danaco"), many[schema.Key](t, rows, "Owner=", "danaco"); o != 1 || k != 1 {
				t.Errorf("%d orgs, %d keys", o, k)
			}
		})
	}
}
