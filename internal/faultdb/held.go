// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package faultdb

import (
	"context"
	"runtime"
	"strings"
	"sync"

	"hanzo.ai/orm"
)

// Held stops chosen transactions before they begin, so a test can act in between.
type Held struct {
	orm.DB

	mu      sync.Mutex
	at      string
	left    int
	arrived chan struct{}
	open    chan struct{}
}

// Hold stops the next n transactions opened under the function whose name holds
// at: each is told on arrived and waits for release.
func (h *Held) Hold(at string, n int) (arrived <-chan struct{}, release func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.at, h.left = at, n
	h.arrived, h.open = make(chan struct{}, n), make(chan struct{})
	open := h.open
	return h.arrived, func() { close(open) }
}

func (h *Held) wait() {
	var pcs [32]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs[:])])
	h.mu.Lock()
	at, arrived, open := h.at, h.arrived, h.open
	found := false
	for f, more := frames.Next(); at != "" && h.left > 0; f, more = frames.Next() {
		if strings.Contains(f.Function, at) {
			found = true
			h.left--
			break
		}
		if !more {
			break
		}
	}
	h.mu.Unlock()
	if found {
		arrived <- struct{}{}
		<-open
	}
}

// RunInTransaction is the store's, held where Hold says.
func (h *Held) RunInTransaction(ctx context.Context, fn func(orm.DB) error) error {
	h.wait()
	return h.DB.RunInTransaction(ctx, fn)
}

// RunInTransactionWith is the store's, held where Hold says.
func (h *Held) RunInTransactionWith(ctx context.Context, o *orm.TxOptions, fn func(orm.DB) error) error {
	h.wait()
	return h.DB.RunInTransactionWith(ctx, o, fn)
}
