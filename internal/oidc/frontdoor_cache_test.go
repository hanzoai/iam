// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"net/http"
	"testing"
)

func TestFrontDoorDescriptors_ETag304AndPublicCacheControl(t *testing.T) {
	app, db := newServer(t)
	seeded := seedApp(t, db, appOpts{clientID: "conf", secret: "s3cret", redirectURIs: []string{testRedirect}})

	for _, path := range []string{
		PathAuthApplication + "?clientId=conf&responseType=code",
		PathAuthMethods + "?clientId=conf",
	} {
		t.Run(path, func(t *testing.T) {
			resp, body := do(t, app, formReqNoBody("GET", path))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200 (%s)", path, resp.StatusCode, body)
			}
			if got := resp.Header.Get("Cache-Control"); got != publicDescriptorCacheControl {
				t.Fatalf("Cache-Control = %q, want %q", got, publicDescriptorCacheControl)
			}
			etag := resp.Header.Get("ETag")
			if etag == "" {
				t.Fatalf("GET %s missing ETag", path)
			}

			// Exact, weak, and list If-None-Match all yield 304 with empty body and no Content-Type.
			for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag} {
				req := formReqNoBody("GET", path)
				req.Header.Set("If-None-Match", inm)
				r304, b304 := do(t, app, req)
				if r304.StatusCode != http.StatusNotModified {
					t.Fatalf("If-None-Match=%s status = %d, want 304", inm, r304.StatusCode)
				}
				if len(b304) != 0 {
					t.Fatalf("304 body = %q, want empty", b304)
				}
				if r304.Header.Get("ETag") != etag {
					t.Fatalf("304 ETag = %q, want %q", r304.Header.Get("ETag"), etag)
				}
				if r304.Header.Get("Cache-Control") != publicDescriptorCacheControl {
					t.Fatalf("304 Cache-Control = %q, want %q", r304.Header.Get("Cache-Control"), publicDescriptorCacheControl)
				}
				if ct := r304.Header.Get("Content-Type"); ct != "" {
					t.Fatalf("304 Content-Type = %q, want empty", ct)
				}
			}

			// Stale ETag returns 200 with full body.
			staleReq := formReqNoBody("GET", path)
			staleReq.Header.Set("If-None-Match", `"stale"`)
			r200, b200 := do(t, app, staleReq)
			if r200.StatusCode != http.StatusOK || len(b200) == 0 {
				t.Fatalf("stale If-None-Match = (%d, len=%d), want (200, >0)", r200.StatusCode, len(b200))
			}

			// Mutating the application changes the ETag so the previous tag misses.
			seeded.EnableWebAuthn = !seeded.EnableWebAuthn
			if err := seeded.UpdateCtx(tctx()); err != nil {
				t.Fatalf("update app: %v", err)
			}
			afterReq := formReqNoBody("GET", path)
			afterReq.Header.Set("If-None-Match", etag)
			rChanged, _ := do(t, app, afterReq)
			if rChanged.StatusCode != http.StatusOK {
				t.Fatalf("after app mutation status = %d, want 200", rChanged.StatusCode)
			}
			if rChanged.Header.Get("ETag") == etag {
				t.Fatalf("ETag did not change after app mutation (%q)", etag)
			}
		})
	}

	// Error responses must never carry public Cache-Control or ETag.
	for _, path := range []string{
		PathAuthApplication + "?clientId=missing",
		PathAuthMethods + "?clientId=missing",
	} {
		resp, _ := do(t, app, formReqNoBody("GET", path))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400", path, resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "" {
			t.Fatalf("error %s carried Cache-Control %q", path, cc)
		}
		if etag := resp.Header.Get("ETag"); etag != "" {
			t.Fatalf("error %s carried ETag %q", path, etag)
		}
	}
}
