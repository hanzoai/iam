// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// refusedEvery is how long refusals of one reason are counted into one line.
var refusedEvery = time.Minute

var (
	refusedMu sync.Mutex
	refusals  = map[string]int{}
)

// refusalReason names why a token was refused, from a closed set, and is empty
// for an error that is not about a token.
func refusalReason(err error) string {
	for _, r := range []struct {
		is   error
		name string
	}{
		{jwt.ErrTokenExpired, "expired"},
		{jwt.ErrTokenNotValidYet, "not valid yet"},
		{jwt.ErrTokenUsedBeforeIssued, "used before issued"},
		{jwt.ErrTokenSignatureInvalid, "bad signature"},
		{jwt.ErrTokenUnverifiable, "no key verifies it"},
		{jwt.ErrTokenMalformed, "malformed"},
		{jwt.ErrTokenInvalidIssuer, "wrong issuer"},
		{errVoided, "voided by its account"},
		{errNotBearer, "not an access token"},
		{errConfined, "delegated for model calls only"},
	} {
		if errors.Is(err, r.is) {
			return r.name
		}
	}
	return ""
}

// LogRefused records that a token was refused. A reason is logged at most once
// every refusedEvery, with how many it covers, and the line names no token and
// nobody.
func LogRefused(err error) {
	reason := refusalReason(err)
	if reason == "" {
		return
	}
	refusedMu.Lock()
	defer refusedMu.Unlock()
	if refusals[reason]++; refusals[reason] > 1 {
		return
	}
	time.AfterFunc(refusedEvery, func() {
		refusedMu.Lock()
		n := refusals[reason]
		delete(refusals, reason)
		refusedMu.Unlock()
		slog.Warn("iam: tokens refused", "reason", reason, "count", n)
	})
}
