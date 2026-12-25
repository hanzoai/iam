// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Unreadable reports whether err is of a row the store did answer with and that
// cannot be decoded. It says nothing about the other rows, or about the store.
func Unreadable(err error) bool {
	var typed *json.UnmarshalTypeError
	var stamp *time.ParseError
	return errors.As(err, &typed) || errors.As(err, &stamp)
}

var unreadable sync.Map

// leftOut logs, once for each row, that a row which cannot be read is left out.
// The error's type is written and not its text, which can carry the row's values.
func leftOut(kind, owner, name string, err error) {
	if _, seen := unreadable.LoadOrStore(kind+"/"+owner+"/"+name, true); !seen {
		slog.Error("iam: a row cannot be read and is left out", "kind", kind, "owner", owner, "name", name, "type", fmt.Sprintf("%T", errors.Unwrap(err)))
	}
}
