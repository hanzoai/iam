// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"io"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/testhttp"
	"hanzo.ai/iam/pkg/schema"
)

// slow is a store that takes delay to answer each query and each write, and
// counts them.
type slow struct {
	orm.DB
	delay         time.Duration
	reads, writes atomic.Int32
}

func (s *slow) Query(kind string) orm.Query { return slowQuery{s.DB.Query(kind), s} }

func (s *slow) Put(ctx context.Context, key orm.Key, src any) (orm.Key, error) {
	s.writes.Add(1)
	time.Sleep(s.delay)
	return s.DB.Put(ctx, key, src)
}

type slowQuery struct {
	orm.Query
	s *slow
}

func (q slowQuery) read() {
	q.s.reads.Add(1)
	time.Sleep(q.s.delay)
}

func (q slowQuery) Filter(f string, v any) orm.Query { return slowQuery{q.Query.Filter(f, v), q.s} }
func (q slowQuery) Order(f string) orm.Query         { return slowQuery{q.Query.Order(f), q.s} }
func (q slowQuery) Limit(n int) orm.Query            { return slowQuery{q.Query.Limit(n), q.s} }

func (q slowQuery) GetAll(ctx context.Context, dst any) ([]orm.Key, error) {
	q.read()
	return q.Query.GetAll(ctx, dst)
}

func (q slowQuery) First(dst any) (orm.Key, bool, error) {
	q.read()
	return q.Query.First(dst)
}

// A token costs a fixed number of round trips, and an unknown client costs one
// read and no write, whatever a round trip takes.
func TestTokenRoundTrips(t *testing.T) {
	db := openTestDB(t)
	seedApp(t, db, appOpts{clientID: "svc", secret: "svc-secret", grants: machineGrants})

	s := &slow{DB: db, delay: time.Second}
	app := zip.New(zip.Config{AppName: "iam-test", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), s)

	for _, c := range []struct {
		name, client  string
		status        int
		reads, writes int32
	}{
		{"unknown client", "nobody", 401, 1, 0},
		{"granted", "svc", 200, 3, 1},
	} {
		s.reads.Store(0)
		s.writes.Store(0)
		start := time.Now()
		resp, body := postToken(t, app, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {c.client},
			"client_secret": {"svc-secret"},
		})
		took := time.Since(start)
		if resp.StatusCode != c.status {
			t.Fatalf("%s: status %d, body %v", c.name, resp.StatusCode, body)
		}
		reads, writes := s.reads.Load(), s.writes.Load()
		if reads > c.reads || writes != c.writes {
			t.Fatalf("%s: %d reads and %d writes, want at most %d and %d", c.name, reads, writes, c.reads, c.writes)
		}
		if limit := time.Duration(reads+writes+1) * s.delay; took > limit {
			t.Fatalf("%s: took %s with %d round trips", c.name, took, reads+writes)
		}
	}
}

// BenchmarkTokenGrant is one client_credentials token through the router.
func BenchmarkTokenGrant(b *testing.B) {
	db, _, _, _ := setupOIDCBench(b)
	a := orm.New[schema.Application](db)
	a.Owner, a.Name, a.ClientId, a.ClientSecret = "admin", "svc", "svc", "svc-secret"
	a.Organization, a.Cert, a.GrantTypes = "hanzo", "cert-bench-mldsa", machineGrants
	a.SetId("admin/svc")
	if err := a.Create(); err != nil {
		b.Fatal(err)
	}
	app := zip.New(zip.Config{AppName: "iam-bench", DisableStartupMessage: true, ReadBufferSize: testhttp.ReadBufferSize})
	Route(app.Group(""), db)
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"svc-secret"}}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := testhttp.Do(app, formReq("POST", PathToken, form))
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			b.Fatalf("status %d", resp.StatusCode)
		}
	}
}
