package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"hanzo.ai/orm"
)

// Row is one row of a page: its key, and the row, nil when it cannot be decoded.
type Row[T any] struct {
	Key orm.Key
	Val *T
}

// pageRows is how many rows Each reads at a time.
const pageRows = 500

// Each hands fn every row query matches, a page at a time in key order, until
// none is left: no listing limit cuts it short. A page and what fn writes for it
// are one transaction, the caller's when db is one. A row that cannot be decoded
// is logged and handed over without a value, so that it costs only itself.
func Each[T any](ctx context.Context, db orm.DB, query func(orm.DB) orm.Query, fn func(tx orm.DB, page []Row[T]) error) error {
	for last := ""; ; {
		var read int
		var next string
		err := db.RunInTransaction(ctx, func(tx orm.DB) error {
			q, err := after(query(tx), last)
			if err != nil {
				return err
			}
			var docs []json.RawMessage
			keys, err := q.Limit(pageRows).GetAll(ctx, &docs)
			if err != nil && !errors.Is(err, orm.ErrNotFound) {
				return err
			}
			if len(keys) != len(docs) {
				return fmt.Errorf("store: %d keys for %d rows", len(keys), len(docs))
			}
			if read = len(keys); read == 0 {
				return nil
			}
			next = keys[read-1].Encode()
			page := make([]Row[T], read)
			for i, key := range keys {
				page[i] = Row[T]{Key: key, Val: new(T)}
				if err := json.Unmarshal(docs[i], page[i].Val); err != nil {
					slog.Error("iam: a row cannot be decoded", "kind", key.Kind(), "id", key.Encode(), "err", err)
					page[i].Val = nil
				}
			}
			return fn(tx, page)
		})
		if err != nil || read < pageRows {
			return err
		}
		last = next
	}
}

// after is q walked in key order from the row after last.
func after(q orm.Query, last string) (orm.Query, error) {
	if w, ok := q.(interface {
		After(string) (orm.Query, error)
	}); ok {
		return w.After(last)
	}
	return orm.After(q, last)
}
