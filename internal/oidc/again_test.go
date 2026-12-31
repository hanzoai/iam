package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
			rows := signupStore(t, fullApp{platform: true, clientID: "portal", secret: "s3cret", org: "hanzo", orgChoice: "create", signup: true})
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
			rows := signupStore(t, fullApp{platform: true, clientID: "portal", secret: "s3cret", org: "hanzo", shared: true, signup: true})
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

// approved is a device code a person has approved, with the server that polls it.
func approved(t *testing.T) (*zip.App, *faultdb.DB, string) {
	t.Helper()
	good, rows := newServer(t)
	seedDeviceApp(t, rows, "hanzo-app")
	_, da := requestDevice(t, good, "hanzo-app", "openid")
	if m := approveAs(t, good, "hanzo", "alice", da["user_code"].(string)); m["status"] != "ok" {
		t.Fatalf("approve: %v", m)
	}
	app, db := faulty(rows)
	return app, db, da["device_code"].(string)
}

// A device code is spent in the write that records its tokens: whichever write
// of the row fails, the code is spent only if tokens were given.
func TestAFailedRedeemKeepsTheCode(t *testing.T) {
	for skip := range 2 {
		app, db, code := approved(t)
		db.FailAfter("tokens", skip, errors.New("disk full"))
		resp, m := pollDevice(t, app, "hanzo-app", code)
		if resp.StatusCode != 200 {
			db.FailWrite("", nil)
			resp, m = pollDevice(t, app, "hanzo-app", code)
		}
		if resp.StatusCode != 200 || m["access_token"] == nil {
			t.Errorf("after write %d failed: %d %v", skip+1, resp.StatusCode, m)
		}
	}
}

func TestARedeemRunsAgain(t *testing.T) {
	for _, at := range []string{"tokens", faultdb.Commit} {
		app, db, code := approved(t)
		db.FailOnce(at, serialization)
		if resp, m := pollDevice(t, app, "hanzo-app", code); resp.StatusCode != 200 || db.Waiting() {
			t.Errorf("%s: %d %v, waiting=%v", at, resp.StatusCode, m, db.Waiting())
		}
	}
}

// A claim is one write: whichever part of it fails, no account is made and the
// claim token serves again; a serialization failure is run again.
func TestAFailedClaimMakesNothing(t *testing.T) {
	approved := func(t *testing.T) (*zip.App, *faultdb.DB, orm.DB, string) {
		good, rows := newServer(t)
		offerAgents(t, rows)
		seedApprover(t, rows, testAgentOrg, "alice", testAgentHint, true, true)
		reg := serviceAuth(t, good, testAgentHint)
		if m := approveAs(t, good, testAgentOrg, "alice", userCodeOf(reg)); m["status"] != "ok" {
			t.Fatalf("approve: %v", m)
		}
		app, db := faulty(rows)
		return app, db, rows, reg["claim_token"].(string)
	}
	// The claim writes the account, the grant's record, the token and the claim's row.
	for _, at := range []struct {
		kind string
		skip int
	}{{"users", 0}, {"audit_logs", 0}, {"tokens", 0}, {"tokens", 1}, {faultdb.Commit, 0}} {
		t.Run(fmt.Sprintf("%s %d", at.kind, at.skip), func(t *testing.T) {
			app, db, rows, token := approved(t)
			db.FailAfter(at.kind, at.skip, errors.New("disk full"))
			if resp, m := claimPoll(t, app, token); resp.StatusCode == 200 || db.Waiting() {
				t.Fatalf("the write was not failed: %d %v", resp.StatusCode, m)
			}
			if n := len(agentAccounts(t, rows, testAgentOrg)); n != 0 {
				t.Fatalf("%d accounts after a failed claim", n)
			}
			db.FailOnce(at.kind, serialization)
			if resp, m := claimPoll(t, app, token); resp.StatusCode != 200 || db.Waiting() {
				t.Fatalf("claim: %d %v", resp.StatusCode, m)
			}
			if n := len(agentAccounts(t, rows, testAgentOrg)); n != 1 {
				t.Errorf("%d accounts", n)
			}
		})
	}
}

// A replay is reported only once the family is gone: a removal that fails is
// answered 503 and leaves the whole family, and the next presentation removes it.
func TestAReplayIsAnsweredWhenItsFamilyIsGone(t *testing.T) {
	for skip := range 2 {
		good, rows := newServer(t)
		seedApp(t, rows, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
		seedUser(t, rows, "alice", "alice@hanzo.ai", "pw")
		first := grantViaPKCE(t, good, "pub", "openid offline_access")["refresh_token"].(string)
		_, out := refresh(t, good, "pub", first, nil)
		second := out["refresh_token"].(string)
		before := many[schema.Token](t, rows, "User=", "hanzo/alice")

		app, db := faulty(rows)
		db.FailAfter("tokens", skip, errors.New("disk full"))
		status, out := refresh(t, app, "pub", first, nil)
		if status != 503 || out["error"] != "temporarily_unavailable" || db.Waiting() {
			t.Fatalf("delete %d refused: %d %v, waiting=%v", skip+1, status, out, db.Waiting())
		}
		if n := many[schema.Token](t, rows, "User=", "hanzo/alice"); n != before {
			t.Fatalf("%d of %d rows left after a removal that failed", n, before)
		}
		if status, out := refresh(t, app, "pub", first, nil); status != 400 || out["error"] != "invalid_grant" {
			t.Fatalf("presented again: %d %v", status, out)
		}
		if status, out := refresh(t, app, "pub", second, nil); status != 400 || out["error"] != "invalid_grant" {
			t.Errorf("the successor still works: %d %v", status, out)
		}
	}
}

// The revocation endpoint answers done only when the family is gone.
func TestARevocationThatFailsIsNotAnsweredAsDone(t *testing.T) {
	good, rows := newServer(t)
	seedApp(t, rows, appOpts{clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
	seedUser(t, rows, "alice", "alice@hanzo.ai", "pw")
	first := grantViaPKCE(t, good, "pub", "openid offline_access")["refresh_token"].(string)
	_, out := refresh(t, good, "pub", first, nil)
	second := out["refresh_token"].(string)
	before := many[schema.Token](t, rows, "User=", "hanzo/alice")

	app, db := faulty(rows)
	revoke := func() int {
		resp, _ := do(t, app, formReq("POST", PathRevoke, url.Values{"client_id": {"pub"}, "token": {second}}))
		return resp.StatusCode
	}
	db.FailAfter("tokens", 1, errors.New("disk full"))
	if status := revoke(); status != 503 || db.Waiting() {
		t.Fatalf("status %d, waiting=%v", status, db.Waiting())
	}
	if n := many[schema.Token](t, rows, "User=", "hanzo/alice"); n != before {
		t.Fatalf("%d of %d rows left after a removal that failed", n, before)
	}
	if status := revoke(); status != 200 {
		t.Fatalf("status %d", status)
	}
	if status, out := refresh(t, app, "pub", second, nil); status != 400 {
		t.Errorf("revoked and still good: %d %v", status, out)
	}
}

// spoil writes a token row that cannot be decoded.
func spoil(t *testing.T, db orm.DB, name string, fields map[string]any) orm.Key {
	t.Helper()
	fields["owner"], fields["name"], fields["expiresIn"] = "admin", name, "no number"
	key := db.NewKey("tokens", "admin/"+name, 0, nil)
	if _, err := db.Put(context.Background(), key, &fields); err != nil {
		t.Fatal(err)
	}
	return key
}

// A row that cannot be decoded does not keep the rest of what it belongs to
// alive: it is ended with them.
func TestABrokenTokenRowDoesNotStopARevocation(t *testing.T) {
	left := func(t *testing.T, db orm.DB, field, value string) int {
		var docs []json.RawMessage
		keys, err := db.Query("tokens").Filter(field, value).GetAll(context.Background(), &docs)
		if err != nil {
			t.Fatal(err)
		}
		return len(keys)
	}
	t.Run("a replay", func(t *testing.T) {
		app, db := newServer(t)
		seedApp(t, db, appOpts{platform: true, clientID: "pub", redirectURIs: []string{testRedirect}, refreshHours: 24})
		seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
		first := grantViaPKCE(t, app, "pub", "openid offline_access")["refresh_token"].(string)
		refresh(t, app, "pub", first, nil)
		row, err := orm.TypedQuery[schema.Token](db).Filter("User=", "hanzo/alice").First()
		if err != nil {
			t.Fatal(err)
		}
		spoil(t, db, "bad", map[string]any{"refreshFamily": row.RefreshFamily})
		if n := left(t, db, "RefreshFamily=", row.RefreshFamily); n != 3 {
			t.Fatalf("a family of %d", n)
		}
		if status, out := refresh(t, app, "pub", first, nil); status != 400 {
			t.Fatalf("replay: %d %v", status, out)
		}
		if n := left(t, db, "RefreshFamily=", row.RefreshFamily); n != 0 {
			t.Errorf("%d rows of the family left", n)
		}
	})
	t.Run("a sign-out", func(t *testing.T) {
		app, db := newServer(t)
		seedApp(t, db, appOpts{platform: true, clientID: "conf", redirectURIs: []string{testRedirect}, refreshHours: 24})
		seedUser(t, db, "alice", "alice@hanzo.ai", "pw")
		grantViaPKCE(t, app, "conf", "openid offline_access")
		spoil(t, db, "bad", map[string]any{"user": "hanzo/alice", "application": "conf"})
		cookie := signIn(t, app, "conf")
		logout(t, app, cookie, "", "everywhere=true")
		if n := left(t, db, "User=", "hanzo/alice"); n != 0 {
			t.Errorf("%d rows left", n)
		}
	})
}
