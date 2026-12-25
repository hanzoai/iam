// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"

	"hanzo.ai/iam/internal/httpx"

	"hanzo.ai/iam/pkg/store"
)

// A store that could not answer says nothing about the caller. A credential that
// needed it is neither good nor bad, so it is answered 503 and tried again, and
// never refused as invalid.

// errStoreUnavailable marks a read the store did not answer.
var errStoreUnavailable = errors.New("verify: store unavailable")

// RetryAfter is how many seconds such an answer asks the caller to wait.
const RetryAfter = "5"

// Unanswered marks the error of a store read as the store not answering, and logs
// it. A row that is not there, two where one is wanted, or one that cannot be
// decoded is an answer and is returned unchanged, as is nil. read names what was being read.
func Unanswered(read string, err error) error {
	if err == nil || isStoreNotFound(err) || errors.Is(err, store.ErrAmbiguous) || errors.Is(err, store.ErrPhoneAmbiguous) || store.Unreadable(err) {
		return err
	}
	// A read the database refused to serialize was answered: the transaction runs
	// again, and the store reports the statement.
	if !errors.Is(err, orm.ErrSerializationFailure) && !errors.Is(err, ormdb.ErrSerializationFailure) {
		logUnanswered(read, err)
	}
	return fmt.Errorf("%w: %w", errStoreUnavailable, err)
}

// IsUnanswered reports whether err came of the store not answering.
func IsUnanswered(err error) bool { return errors.Is(err, errStoreUnavailable) }

// Unavailable is the answer to a request whose credential the store could not
// check: 503, to be tried again. A typed op that returns it declares 503 and
// Retry-After.
func Unavailable() *httpx.Answer {
	return httpx.Later(http.StatusServiceUnavailable, "the sign-in could not be checked; try again",
		"temporarily_unavailable", RetryAfter)
}

// answerUnread is [Unavailable] for a read that failed with err, logged under read.
func answerUnread(read string, err error) *httpx.Answer {
	_ = Unanswered(read, err)
	return Unavailable()
}

func isStoreNotFound(err error) bool {
	return errors.Is(err, orm.ErrNotFound) || errors.Is(err, sql.ErrNoRows)
}

var (
	loggedMu sync.Mutex
	logged   = map[string]time.Time{}
)

// logUnanswered writes one line a minute for each read and cause. An error's text
// can carry the value looked up or an address, so only its cause and type are
// written.
func logUnanswered(read string, err error) {
	cause := "error"
	var timed net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timed) && timed.Timeout():
		cause = "timeout"
	case errors.Is(err, context.Canceled):
		cause = "canceled"
	}
	root := err
	for next := errors.Unwrap(root); next != nil; next = errors.Unwrap(root) {
		root = next
	}

	now := time.Now()
	loggedMu.Lock()
	defer loggedMu.Unlock()
	key := read + " " + cause
	if now.Sub(logged[key]) < time.Minute {
		return
	}
	logged[key] = now
	slog.Error("iam: the store did not answer", "read", read, "cause", cause, "type", fmt.Sprintf("%T", root))
}
