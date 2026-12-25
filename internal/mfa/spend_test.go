package mfa_test

import (
	"context"
	"errors"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/faultdb"
	"hanzo.ai/iam/internal/mfa"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/internal/routes"
	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/store"
)

// A factor that is not written does not spend the code that proved it.
func TestAFailedEnrolKeepsTheCode(t *testing.T) {
	unsetEnv(t, factor.EnvRequire2FAOrgs)
	h := newHarness(t)
	box := &inbox{}
	otp.BindSender(box)
	t.Cleanup(func() { otp.BindSender(nil) })
	db := &faultdb.DB{DB: h.db}
	h.app = zip.New(zip.Config{AppName: "spend", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	routes.Route(h.app, db)
	if err := h.app.Build(); err != nil {
		t.Fatal(err)
	}
	alice, err := store.GetUserByName(context.Background(), h.db, "hanzo", "alice")
	if err != nil {
		t.Fatal(err)
	}
	alice.Email = "alice@hanzo.ai"
	if err := alice.UpdateCtx(context.Background()); err != nil {
		t.Fatal(err)
	}
	as := h.token(t, "hanzo/alice")
	if _, m := h.do(t, "POST", mfa.PathInitiate, as, `{"mfaType":"email"}`); m["status"] != "ok" {
		t.Fatalf("initiate: %v", m)
	}
	enable := `{"mfaType":"email","passcode":"` + box.code(t) + `"}`

	db.FailWrite("users", errors.New("disk full"))
	if _, m := h.do(t, "POST", mfa.PathEnable, as, enable); m["status"] == "ok" {
		t.Fatalf("the write was not failed: %v", m)
	}
	db.FailWrite("users", nil)
	if _, m := h.do(t, "POST", mfa.PathEnable, as, enable); m["status"] != "ok" {
		t.Fatalf("the code was spent by the failed enrolment: %v", m)
	}
}
