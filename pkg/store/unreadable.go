// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"hanzo.ai/orm"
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

// Each hands fn every row q matches by its key, one at a time, so that a row
// that cannot be decoded costs only itself: it is logged and handed over as nil.
// It is for the callers that end what rows grant, which must reach every one.
func Each[T any](ctx context.Context, q orm.Query, fn func(key orm.Key, row *T) error) error {
	var docs []json.RawMessage
	keys, err := q.GetAll(ctx, &docs)
	if errors.Is(err, orm.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(keys) != len(docs) {
		return fmt.Errorf("store: %d keys for %d rows", len(keys), len(docs))
	}
	for i, key := range keys {
		row := new(T)
		if err := json.Unmarshal(docs[i], row); err != nil {
			slog.Error("iam: a row cannot be decoded", "kind", key.Kind(), "id", key.Encode(), "err", err)
			row = nil
		}
		if err := fn(key, row); err != nil {
			return err
		}
	}
	return nil
}
