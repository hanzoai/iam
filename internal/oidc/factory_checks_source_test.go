// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
	"hanzo.ai/orm"
)

// Model a committed claim whose acknowledgement never reached IAM.
type lostChecksSourceAck struct {
	orm.DB
	name string
	lost bool
}

func (db *lostChecksSourceAck) CreateIfAbsent(ctx context.Context, k orm.Key, src any) (bool, error) {
	created, err := db.DB.CreateIfAbsent(ctx, k, src)
	if row, ok := src.(*schema.LoginChallenge); ok && created && row.Name == db.name {
		db.lost = true
		return false, errors.New("lost acknowledgement")
	}
	return created, err
}

func checksSnapshot() fr.ChecksSnapshot {
	rev := strings.Repeat("a", 40)
	return fr.ChecksSnapshot{OwnerID: "13", WorkflowBlob: strings.Repeat("b", 40), Assignment: fr.ChecksAssignment{
		Repository: "hanzoai/git", RepositoryID: "17", Revision: rev, WorkflowCommit: rev,
		RunID: "21", AttemptID: "31", Attempt: "1", JobID: "44", TaskID: "77", Architecture: "linux-amd64", JobUID: "12345678-aaaa-bbbb-cccc-001122334455",
	}}
}

func TestFactoryChecksSourceNoPublicExchange(t *testing.T) {
	f := exchangeTest(t)
	// Independently verify a signed assertion containing only the private
	// assignment extension. A generic assertion would otherwise be valid.
	now := time.Now()
	k := &cluster{iss: testFactoryIssuer, exactIssuer: true, keys: map[string]any{"cloud": f.cloud.PublicKey()}, until: now.Add(time.Minute), reread: true}
	issuers := map[string]*cluster{testFactoryIssuer: k}
	claims := assertionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Subject: saSubject + "hanzo:cloud", Issuer: testFactoryIssuer, Audience: jwt.ClaimStrings{fr.IAMIssuer},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ID: "test",
	}}
	check := func() error {
		token := jwt.NewWithClaims(SigningMethodMLDSA65, claims)
		token.Header["kid"] = "cloud"
		raw, err := token.SignedString(f.cloud)
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifyAssertion(raw, []string{fr.IAMIssuer}, nil, issuers)
		return err
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	snapshot := checksSnapshot()
	claims.FactoryChecksSource = &snapshot
	if !errors.Is(check(), errUnconfiguredIssuer) {
		t.Fatal("private source accepted by ordinary assertion verifier")
	}
}

func TestFactoryExchangeChecksSource(t *testing.T) {
	f := exchangeTest(t)
	ctx := t.Context()
	disabled := f.start(t)
	expected := checksSnapshot()
	if !validChecksSource(expected) {
		t.Fatal("invalid test snapshot")
	}
	cfg := f.cfg
	pin := expected
	cfg.ChecksSource = &pin
	cfg.ChecksSourceUntil = time.Now().Add(45 * time.Second)
	if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
		t.Fatal("ordinary source implied private checks access")
	}
	app, err := store.GetApplicationByClientId(ctx, f.db, cfg.CloudClientID)
	if err != nil || app == nil {
		t.Fatal("missing test application")
	}
	grant := func(allow bool) {
		t.Helper()
		app.Scopes = []*schema.ScopeItem{{Name: sourceScope}}
		if allow {
			app.Scopes = append(app.Scopes, &schema.ScopeItem{Name: checksSourceScope})
		}
		if err := app.UpdateCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	grant(true)
	for _, until := range []time.Time{{}, time.Now().Add(-time.Minute), time.Now().Add(6 * time.Minute)} {
		bad := cfg
		bad.ChecksSourceUntil = until
		if _, err := newFactoryExchange(ctx, f.db, bad); err == nil {
			t.Fatal("invalid deadline allowed")
		}
	}
	for _, alter := range []func(*fr.ChecksSnapshot){
		func(x *fr.ChecksSnapshot) { x.Assignment.Repository = "hanzoai/other" },
		func(x *fr.ChecksSnapshot) { x.Assignment.TaskID = "" },
		func(x *fr.ChecksSnapshot) { x.Assignment.JobUID = "" },
		func(x *fr.ChecksSnapshot) { x.Assignment.WorkflowCommit = strings.Repeat("f", 40) },
		func(x *fr.ChecksSnapshot) { x.OwnerID = "" },
		func(x *fr.ChecksSnapshot) { x.WorkflowBlob = "" },
	} {
		pin = expected
		alter(&pin)
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("accepted unbound source enrollment")
		}
	}
	pin = expected
	start := func() *factoryExchange {
		t.Helper()
		ex, err := newFactoryExchange(ctx, f.db, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return ex
	}
	ex, other := start(), start()
	pin.Assignment.JobID = "300" // mutation after enrollment must not retarget it
	request := func(s *fr.ChecksSnapshot) fr.ExchangeRequest { return f.projectRequest(t, checksSourceScope, nil, s) }
	in := request(&expected)
	deny := func(ex *factoryExchange, peer string, q fr.ExchangeRequest) {
		t.Helper()
		if out, err := ex.exchange(ctx, peer, &q); err == nil || out != nil {
			t.Fatal("unexpected source permission")
		}
	}
	deny(disabled, fr.CloudSAN, in)
	deny(ex, fr.GitSAN, in)
	expired := *ex
	expired.checksSourceUntil = time.Now().Add(-time.Second)
	deny(&expired, fr.CloudSAN, in)
	for _, change := range []func(*fr.ExchangeRequest){
		func(q *fr.ExchangeRequest) { q.ClientID = "other" },
		func(q *fr.ExchangeRequest) { q.Audience = "hanzo-cloud" },
		func(q *fr.ExchangeRequest) { q.Scope = sourceScope },
	} {
		bad := in
		change(&bad)
		deny(ex, fr.CloudSAN, bad)
	}
	deny(ex, fr.CloudSAN, request(nil))
	deny(ex, fr.CloudSAN, f.projectRequest(t, checksSourceScope, &fr.PushCandidate{}, &expected))
	for _, scope := range []string{sourceScope, submitScope, statusScope, pushScope, checksClaimScope, checksReportScope, checksSourceScope + " " + sourceScope} {
		deny(ex, fr.CloudSAN, f.projectRequest(t, scope, nil, &expected))
	}
	for _, edit := range []func(*fr.ChecksSnapshot){
		func(x *fr.ChecksSnapshot) { x.OwnerID = "18" },
		func(x *fr.ChecksSnapshot) { x.WorkflowBlob = strings.Repeat("d", 40) },
		func(x *fr.ChecksSnapshot) { x.Assignment.RepositoryID = "19" },
		func(x *fr.ChecksSnapshot) {
			x.Assignment.Revision = strings.Repeat("c", 40)
			x.Assignment.WorkflowCommit = x.Assignment.Revision
		},
		func(x *fr.ChecksSnapshot) { x.Assignment.RunID = "8" },
		func(x *fr.ChecksSnapshot) { x.Assignment.AttemptID = "93" },
		func(x *fr.ChecksSnapshot) { x.Assignment.Attempt = "2" },
		func(x *fr.ChecksSnapshot) { x.Assignment.JobID = "300" },
		func(x *fr.ChecksSnapshot) { x.Assignment.TaskID = "5" },
		func(x *fr.ChecksSnapshot) { x.Assignment.JobUID = "12345678-aaaa-bbbb-cccc-001122334466" },
	} {
		x := expected
		edit(&x)
		deny(ex, fr.CloudSAN, request(&x))
	}
	grant(false)
	deny(ex, fr.CloudSAN, in)
	grant(true)
	if got := many[schema.LoginChallenge](t, f.db, "Kind=", KindWorkloadJTI); got != 0 {
		t.Fatalf("denial spent %d challenges", got)
	}
	// Distinct projections from different issuer replicas race the same
	// task. Discarding the winner must never allow a second receipt.
	q2 := request(&expected)
	results := make(chan *fr.ExchangeResponse, 2)
	for replica, q := range map[*factoryExchange]fr.ExchangeRequest{ex: in, other: q2} {
		go func() {
			res, err := replica.exchange(ctx, fr.CloudSAN, &q)
			if err != nil && res != nil {
				t.Error("ambiguous response disclosed a receipt")
			}
			results <- res
		}()
	}
	out, second := <-results, <-results
	if out == nil {
		out, second = second, out
	}
	if out == nil || second != nil || (out.Challenge != in.Challenge && out.Challenge != q2.Challenge) || out.ExpiresIn < 1 || out.ExpiresIn > 45 {
		t.Fatal("expected exactly one approval-bounded receipt")
	}
	deny(other, fr.CloudSAN, in)
	deny(ex, fr.CloudSAN, q2)
	deny(other, fr.CloudSAN, request(&expected))
	// An independently approved second task loses the successful write
	// response. It must stay spent even when a new projection is supplied.
	pin = expected
	pin.Assignment.TaskID = "78"
	fail, healthy := start(), start()
	db := &lostChecksSourceAck{DB: f.db, name: workloadJTIName(testFactoryIssuer, "factory-checks-source/17/78")}
	fail.db = db
	deny(fail, fr.CloudSAN, request(&pin))
	if !db.lost {
		t.Fatal("missing simulated claim loss")
	}
	deny(healthy, fr.CloudSAN, request(&pin))
	row, err := orm.Get[schema.LoginChallenge](f.db, challengeOwner+"/"+db.name)
	if err != nil || row == nil || !row.Used || row.ExpireIn < cfg.ChecksSourceUntil.Add(assertionLeeway).Unix() {
		t.Fatal("ambiguous claim not retained through skew")
	}
	if fr.VerifyWorkload(ctx, f.verify, out.AccessToken, in.ClientID, "hanzo/hanzo-cloud", "hanzo-git", checksSourceScope) != nil {
		t.Fatal("invalid source receipt")
	}
	if fr.IAMVerifier(f.verify)(ctx, out.AccessToken, in.ClientID, checksSourceScope) == nil {
		t.Fatal("source accepted on generic operations")
	}
	var claims Claims
	_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, &claims)
	if err != nil || claims.FactoryChecksSource == nil || *claims.FactoryChecksSource != expected || claims.FactoryPush != nil || !validFactoryChallenge(claims.ID) || claims.ExpiresAt.Time.After(cfg.ChecksSourceUntil) || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 90*time.Second {
		t.Fatal("source receipt lost binding")
	}
	for _, scope := range []string{checksSourceScope, "openid " + checksSourceScope} {
		signer := NewMLDSASigner(f.cloud, "cloud", factoryIAMIssuer)
		if !privateReleaseScope(scope) {
			t.Fatal("ordinary workload path accepts private scope")
		}
		if _, err := signer.SignUserToken(Identity{Id: "hanzo/a"}, "hanzo", "hanzo-cloud", "hanzo-git", scope, time.Minute, time.Now()); err == nil {
			t.Fatal("ordinary signer minted a checks receipt")
		}
	}
}
