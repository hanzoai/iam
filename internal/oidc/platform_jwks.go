// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"errors"
	"sync"
	"time"
)

const jwksReadBudget = 2 * time.Second

type platformDocument struct {
	body []byte
	etag string
	at   time.Time
}

// Each platform issuer shares one read across all aliases. No timer, disk
// snapshot or request context is retained between reads.
type platformKeySet struct {
	mu     sync.Mutex
	doc    platformDocument
	flight context.Context
	failed time.Time
	err    error
}

type readPlatformKeys func(context.Context) ([]byte, string, error)

func (k *platformKeySet) current(ctx context.Context, read readPlatformKeys) (platformDocument, error) {
	for {
		k.mu.Lock()
		if ctx.Err() != nil {
			k.mu.Unlock()
			return platformDocument{}, errStoreUnavailable
		}
		now := time.Now()
		age := now.Sub(k.doc.at)
		if k.flight == nil && age >= jwksTTL/2 && now.Sub(k.failed) >= jwksRetry {
			shared, cancel := context.WithTimeout(context.Background(), jwksReadBudget)
			k.flight = shared
			go k.refresh(shared, cancel, now, read)
		}
		if age < jwksTTL {
			doc := k.doc
			k.mu.Unlock()
			return doc, nil
		}
		flight, err := k.flight, k.err
		k.mu.Unlock()
		if flight == nil {
			return platformDocument{}, err
		}
		// Even a store ignoring cancellation cannot hold an HTTP waiter
		// indefinitely or start a second overlapping read.
		select {
		case <-ctx.Done():
			return platformDocument{}, errStoreUnavailable
		case <-flight.Done():
			if flight.Err() == context.DeadlineExceeded {
				return platformDocument{}, errStoreUnavailable
			}
		}
	}
}

// A disconnected verifier must not cancel a refresh shared by other
// verifiers. The read may only capture the issuer's own DB handle.
func (k *platformKeySet) refresh(ctx context.Context, cancel context.CancelFunc, start time.Time, read readPlatformKeys) {
	defer cancel() // Wake the waiters only after publishing the result.
	body, tag, err := readDocument(ctx, read)
	k.mu.Lock()
	defer k.mu.Unlock()
	if ctx.Err() != nil || time.Since(start) >= jwksReadBudget {
		err = errStoreUnavailable
	}
	if err == nil {
		// A confirmed empty keys array also replaces the previous document.
		k.doc = platformDocument{body, tag, start}
		k.failed = time.Time{}
	} else {
		k.failed = time.Now()
		if !IsUnanswered(err) {
			k.doc = platformDocument{}
		}
	}
	k.err = err
	k.flight = nil
}

// The asynchronous reader runs outside HTTP recovery middleware.
// Fail closed and release waiters even if a driver panics.
func readDocument(ctx context.Context, read readPlatformKeys) (body []byte, tag string, err error) {
	defer func() {
		if recover() != nil {
			body, tag, err = nil, "", errors.New("jwks: publisher panic")
		}
	}()
	return read(ctx)
}
