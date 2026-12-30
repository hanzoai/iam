// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"zap-proto.io/zip"
)

func TestPlatformJWKSRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var k platformKeySet
		var calls atomic.Int32
		release := make(chan struct{})
		read := func(context.Context) ([]byte, string, error) {
			switch calls.Add(1) {
			case 1:
				return []byte("first"), "one", nil
			case 2:
				<-release
				return []byte("second"), "two", nil
			default:
				return []byte(`{"keys":[]}`), "empty", nil
			}
		}
		check := func(tag string) {
			d, err := k.current(t.Context(), read)
			if err != nil || d.etag != tag {
				t.Errorf("etag %q, error %v, want %q", d.etag, err, tag)
			}
		}
		check("one")
		time.Sleep(jwksTTL/2 - time.Nanosecond)
		check("one")
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("premature refresh")
		}
		time.Sleep(time.Nanosecond)
		for range 64 {
			go check("one")
		}
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("refresh must be coalesced")
		}
		close(release)
		synctest.Wait()
		check("two")
		time.Sleep(jwksTTL / 2)
		check("two")
		synctest.Wait()
		check("empty")
		if calls.Load() != 3 {
			t.Fatal("extra reads")
		}
	})
}

func TestPlatformJWKSFailureAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := platformKeySet{doc: platformDocument{[]byte("old"), "old", time.Now()}}
		var calls atomic.Int32
		read := func(context.Context) ([]byte, string, error) {
			if calls.Add(1) == 1 {
				return nil, "", errStoreUnavailable
			}
			return []byte("new"), "new", nil
		}
		time.Sleep(jwksTTL - time.Second)
		got, err := k.current(t.Context(), read)
		if got.etag != "old" || err != nil {
			t.Fatal("valid read blocked")
		}
		synctest.Wait()
		time.Sleep(time.Second)
		for range 100 {
			if d, e := k.current(t.Context(), read); !IsUnanswered(e) || d.body != nil {
				t.Fatal("stale document")
			}
		}
		if calls.Load() != 1 {
			t.Fatal("retry storm")
		}
		time.Sleep(jwksRetry - time.Second)
		if d, e := k.current(t.Context(), read); d.etag != "new" || e != nil {
			t.Fatal("failed to recover")
		}
	})
}

func TestPlatformJWKSTimeoutAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var k platformKeySet
		var calls atomic.Int32
		release := make(chan struct{})
		read := func(ctx context.Context) ([]byte, string, error) {
			calls.Add(1)
			<-release
			if ctx.Err() != context.DeadlineExceeded {
				t.Error("shared deadline lost")
			}
			return []byte("late"), "late", nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		var failed atomic.Int32
		wait := func(ctx context.Context) {
			if d, e := k.current(ctx, read); IsUnanswered(e) && d.body == nil {
				failed.Add(1)
			}
		}
		go wait(ctx)
		for range 16 {
			go wait(t.Context())
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if failed.Load() != 1 {
			t.Fatal("cancellation did not release exactly one waiter")
		}
		time.Sleep(jwksReadBudget)
		synctest.Wait()
		if failed.Load() != 17 {
			t.Fatal("deadline not enforced")
		}
		start := time.Now()
		wait(t.Context())
		if time.Since(start) != 0 || calls.Load() != 1 {
			t.Fatal("expired flight blocked or duplicated")
		}
		close(release)
		synctest.Wait()
		wait(t.Context())
		if failed.Load() != 19 {
			t.Fatal("accepted late response")
		}
	})
}

func TestPlatformJWKSAliasExpiry(t *testing.T) {
	app := zip.New(zip.Config{DisableStartupMessage: true})
	var s jwksSource
	s.set.failed, s.set.err = time.Now(), errStoreUnavailable
	s.set.doc = platformDocument{[]byte(`{"keys":[]}`), `"old"`, time.Now().Add(-50 * time.Second)}
	paths := []string{PathJWKS, PathJWKSJSONV1, PathJWKSRoot, PathJWKSJSON}
	for _, path := range paths {
		app.Group("").Raw("GET", path, s.serve)
	}
	for _, path := range paths {
		before := time.Now()
		req := formReqNoBody("GET", path)
		req.Header.Set("If-None-Match", `"old"`)
		res, _ := do(t, app, req)
		checkPlatformLifetime(t, res.Header.Get("Cache-Control"), s.set.doc.at, int((jwksTTL-before.Sub(s.set.doc.at))/time.Second))
		if res.StatusCode != 304 {
			t.Fatalf("%s conditional freshness = %d %s", path, res.StatusCode, res.Header.Get("Cache-Control"))
		}
	}
	s.set.mu.Lock()
	s.set.doc.at = time.Now().Add(-jwksTTL)
	s.set.mu.Unlock()
	for _, path := range paths {
		req := formReqNoBody("GET", path)
		req.Header.Set("If-None-Match", `"old"`)
		res, _ := do(t, app, req)
		if res.StatusCode != 503 || res.Header.Get("Retry-After") != RetryAfter || res.Header.Get("ETag") != "" || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s stale conditional = %d", path, res.StatusCode)
		}
	}
}

func TestPlatformJWKSPublisherFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := platformKeySet{doc: platformDocument{[]byte("old"), "old", time.Now().Add(-jwksTTL / 2)}}
		bad := func(context.Context) ([]byte, string, error) { panic("test") }
		if d, e := k.current(t.Context(), bad); d.etag != "old" || e != nil {
			t.Fatal("failed to serve valid set before refresh")
		}
		synctest.Wait()
		if d, e := k.current(t.Context(), bad); d.body != nil || e == nil || IsUnanswered(e) {
			t.Fatal("failed publication did not invalidate")
		}
	})
}

// Allow for elapsed test time but never grant another full lifetime on a cache hit.
func checkPlatformLifetime(t *testing.T, got string, earliest time.Time, maxAge int) {
	t.Helper()
	minAge := max(0, int((jwksTTL-time.Since(earliest))/time.Second))
	for age := minAge; age <= maxAge; age++ {
		if got == fmt.Sprintf("public, max-age=%d, must-revalidate", age) {
			return
		}
	}
	t.Fatalf("Cache-Control %q outside %d..%d seconds", got, minAge, maxAge)
}
