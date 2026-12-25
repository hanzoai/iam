package mfa_test

import (
	"context"
	"errors"
	"testing"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/mfa"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A factor is not changed while the account's other sessions could not be ended.
func TestAFailedRevocationChangesNoFactor(t *testing.T) {
	h := newHarness(t)
	alice := h.token(t, "hanzo/alice")
	_, m := h.do(t, "POST", mfa.PathInitiate, alice, `{}`)
	secret := dataString(m, "secret")
	if _, m := h.do(t, "POST", mfa.PathEnable, alice, `{"secret":"`+secret+`","passcode":"`+totpNow(t, secret)+`"}`); m["status"] != "ok" {
		t.Fatalf("enable: %v", m)
	}
	s := orm.New[schema.Session](h.db)
	s.Owner, s.Name, s.Application = "hanzo", "alice", "hanzo-app"
	s.SessionId = []string{"sid"}
	s.SetId("hanzo/alice/hanzo-app")
	if err := s.CreateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}

	db := &faultdb.DB{DB: h.db}
	h.app = zip.New(zip.Config{AppName: "revoke", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(h.app, db)
	if err := h.app.Build(); err != nil {
		t.Fatal(err)
	}
	db.FailWrite("sessions", errors.New("disk full"))
	if st, m := h.do(t, "DELETE", mfa.Path, alice, `{}`); st == 200 {
		t.Fatalf("answered done with a session still live: %v", m)
	}
	u, err := store.GetUserByName(context.Background(), h.db, "hanzo", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.TotpSecret == "" {
		t.Error("the factor was removed")
	}
}
