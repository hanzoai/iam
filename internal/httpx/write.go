// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
	"zap-proto.io/zip"
)

// A write that failed is one of three things. Its outcome is not known: 504
// write_unconfirmed, never repeated here and with no Retry-After. It was not
// made and may be tried again: 503 with Retry-After. Or the request is at fault,
// or the server is. The database's words go to the log and never to the caller.

// CodeUnconfirmed is the code of a write whose outcome is not known.
const CodeUnconfirmed = "write_unconfirmed"

const (
	unconfirmedMsg = "We could not confirm the change. Check before you repeat it."
	untriedMsg     = "the change was not made; try again"
	untriedCode    = "temporarily_unavailable"
	readOnlyState  = "25006"
)

// Unconfirmed reports whether err is of a write that may or may not have been
// made.
func Unconfirmed(err error) bool {
	var answered *zip.HTTPError
	return errors.Is(err, orm.ErrUnconfirmed) || errors.As(err, &answered) && answered.Code == CodeUnconfirmed
}

// Untried reports whether err says nothing was written and the same request may
// succeed later: no connection, a deadline before anything was sent, a database
// that takes no writes, or a transaction the store rolled back. Ask
// [Unconfirmed] first.
func Untried(err error) bool {
	var network net.Error
	var state interface{ SQLState() string }
	var answered *zip.HTTPError
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &network) ||
		errors.As(err, &state) && state.SQLState() == readOnlyState ||
		errors.Is(err, orm.ErrSerializationFailure) || errors.Is(err, ormdb.ErrSerializationFailure) ||
		errors.As(err, &answered) && answered.Code == untriedCode
}

// Unwritten is the answer to a write that failed with err when its outcome is
// not known or it may be tried again, and nil for any other error.
func Unwritten(err error) *Answer {
	switch {
	case Unconfirmed(err):
		slog.Error("iam: a write was not confirmed", "err", err)
		return Bad(http.StatusGatewayTimeout, unconfirmedMsg, CodeUnconfirmed)
	case Untried(err):
		slog.Error("iam: a write was not made", "err", err)
		return Later(http.StatusServiceUnavailable, untriedMsg, untriedCode, "5")
	}
	return nil
}

// Refuse answers err: as [Unwritten] where it is one of those, else as a refusal
// that says what err says. It is for errors whose text is IAM's own.
func Refuse(c *zip.Ctx, err error) error {
	if a := Unwritten(err); a != nil {
		return Write(c, a)
	}
	return Err(c, err.Error())
}

// faulted is the answer to a failed store call, which keeps the failure: the
// caller reads the answer alone, and a transaction still sees why it failed, a
// serialization failure it runs again for among them.
type faulted struct {
	answer *zip.HTTPError
	cause  error
}

func (f faulted) Error() string   { return f.answer.Error() }
func (f faulted) Unwrap() []error { return []error{f.answer, f.cause} }

// Fault is the error of a typed operation whose store call failed with err. A
// serialization failure is not logged here: the transaction runs again, and the
// store reports the statement.
func Fault(err error) error {
	switch {
	case errors.Is(err, orm.ErrSerializationFailure) || errors.Is(err, ormdb.ErrSerializationFailure):
		return faulted{&zip.HTTPError{Status: http.StatusServiceUnavailable, Code: untriedCode, Msg: untriedMsg}, err}
	case Unconfirmed(err):
		slog.Error("iam: a write was not confirmed", "err", err)
		return faulted{&zip.HTTPError{Status: http.StatusGatewayTimeout, Code: CodeUnconfirmed, Msg: unconfirmedMsg}, err}
	case Untried(err):
		slog.Error("iam: a write was not made", "err", err)
		return faulted{&zip.HTTPError{Status: http.StatusServiceUnavailable, Code: untriedCode, Msg: untriedMsg}, err}
	}
	slog.Error("iam: the store failed", "err", err)
	return faulted{zip.ErrInternal("server_error"), err}
}
