// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package httpx

import (
	"bytes"
	"context"
	"sync/atomic"

	"zap-proto.io/zip"
)

// REST binds a typed operation to its own HTTP leaf. These handlers need
// the original request for bearer verification, audit and protocol-specific
// responses. Other transports and in-process calls never traverse the leaf.
// The binding is unique per registration, single use and expires on return.
func REST[Out, In any](serve func(*zip.Ctx, *In) error) (zip.Handler, zip.TypedHandler[In, zip.Verbatim[Out]]) {
	type key struct{ _ byte }
	k := new(key)
	bind := func(c *zip.Ctx) error {
		original := c.Context()
		var request atomic.Pointer[zip.Ctx]
		request.Store(c)
		c.SetContext(context.WithValue(original, k, &request))
		defer func() {
			request.Store(nil)
			c.SetContext(original)
		}()
		return c.Next()
	}
	run := func(ctx context.Context, in *In) (*zip.Verbatim[Out], error) {
		request, _ := ctx.Value(k).(*atomic.Pointer[zip.Ctx])
		if request == nil {
			return nil, zip.ErrNotFound("HTTP request required")
		}
		c := request.Swap(nil)
		if c == nil {
			return nil, zip.ErrNotFound("HTTP request required")
		}
		if err := serve(c, in); err != nil {
			return nil, err
		}
		resp := c.Fiber().Response()
		return &zip.Verbatim[Out]{Body: zip.Body{
			Status: resp.StatusCode(),
			Type:   string(resp.Header.ContentType()),
			Bytes:  bytes.Clone(resp.Body()),
		}}, nil
	}
	return bind, run
}
