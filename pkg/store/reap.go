// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// Dead rows are removed after a write of their own kind, a few a time. It runs
// only over a PostgreSQL pool (BindPool): the statements it needs, a look at the
// catalog and FOR UPDATE SKIP LOCKED, have no spelling in the orm. And it runs
// only when the indexes it reads by are there and valid, which the operator
// makes (LLM.md): without them a write would scan every row of the kind.

const (
	// reapRows is how many rows one pass looks at.
	reapRows = 4
	// reapTimeout bounds one pass.
	reapTimeout = 2 * time.Second
)

var (
	pool    atomic.Pointer[sql.DB]
	reaping atomic.Bool
)

// BindPool names the PostgreSQL pool the identity store runs on. nil unbinds.
func BindPool(p *sql.DB) { pool.Store(p) }

// index is an index by name and what its definition (pg_get_indexdef) must say.
type index struct {
	name string
	says []string
}

// lapseIndex is the index a pass over kind reads by. Its expression carries the
// collation the orm compares text ranges in.
func lapseIndex(kind string) index {
	return index{"idx_" + kind + "_lapse", []string{`'lapse'`, `COLLATE "C"`, "'" + kind + "'", "deleted = false"}}
}

var familyIndex = index{"idx_tokens_refreshFamily", []string{`'refreshFamily'`, "'tokens'", "deleted = false"}}

// reaped is the kinds a write removes from, and the indexes each needs.
var reaped = map[string][]index{
	"tokens":           {lapseIndex("tokens"), familyIndex},
	"login_challenges": {lapseIndex("login_challenges")},
	"verifications":    {lapseIndex("verifications")},
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// missing names the indexes of want that q's store does not hold valid.
func missing(ctx context.Context, q querier, want []index) ([]string, error) {
	var out []string
	for _, ix := range want {
		rows, err := q.QueryContext(ctx, `SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i `+
			`JOIN pg_class c ON c.oid = i.indexrelid `+
			`WHERE i.indrelid = to_regclass('_entities') AND c.relname = $1::text`, ix.name)
		if err != nil {
			return nil, err
		}
		var valid bool
		var def string
		if rows.Next() {
			if err := rows.Scan(&valid, &def); err != nil {
				rows.Close()
				return nil, err
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
		for _, s := range ix.says {
			valid = valid && strings.Contains(def, s)
		}
		if !valid {
			out = append(out, ix.name)
		}
	}
	return out, nil
}

// Reap removes a few dead rows of kind. A write of that kind calls it once it has
// committed. It does not make the caller wait: it runs on its own, one at a time
// in a process, and what fails or is skipped is left for a later write.
func Reap(kind string, now time.Time) {
	p := pool.Load()
	if p == nil || !reaping.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer reaping.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), reapTimeout)
		defer cancel()
		if err := reap(ctx, p, kind, now); err != nil {
			slog.Debug("iam: dead rows were not removed", "kind", kind, "err", err)
		}
	}()
}

// reap is one pass, in one transaction, never retried. The rows it takes are
// locked, and rows another server holds are passed over.
func reap(ctx context.Context, p *sql.DB, kind string, now time.Time) error {
	need, ok := reaped[kind]
	if !ok {
		return fmt.Errorf("store: %q is not removed from after a write", kind)
	}
	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if gone, err := missing(ctx, tx, need); err != nil || len(gone) > 0 {
		return err
	}
	// kind is a key of reaped, written as a literal so the partial index applies.
	where := `kind = '` + kind + `' AND deleted = false`
	rows, err := tx.QueryContext(ctx, `SELECT id, data FROM _entities WHERE `+where+
		` AND data->>'lapse' COLLATE "C" > '' AND data->>'lapse' COLLATE "C" < $1::text`+
		` ORDER BY data->>'lapse' COLLATE "C" LIMIT `+fmt.Sprint(reapRows)+` FOR UPDATE SKIP LOCKED`,
		schema.Stamp(now.Add(-Grace).Unix()))
	if err != nil {
		return err
	}
	ids, docs, err := scanRows(rows)
	if err != nil {
		return err
	}
	members := func(ctx context.Context, id string) ([]json.RawMessage, error) {
		rows, err := tx.QueryContext(ctx, `SELECT id, data FROM _entities WHERE `+where+
			` AND data->>'refreshFamily' = $1::text LIMIT `+fmt.Sprint(familyRows), id)
		if err != nil {
			return nil, err
		}
		_, docs, err := scanRows(rows)
		return docs, err
	}
	for i, id := range ids {
		gone, until, err := judge(ctx, kind, docs[i], now, members)
		if err != nil {
			return err
		}
		if gone {
			_, err = tx.ExecContext(ctx, `UPDATE _entities SET `+emptied+` WHERE id = $1::text AND `+where, id)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE _entities SET data = jsonb_set(data, '{lapse}', to_jsonb($1::text)) `+
				`WHERE id = $2::text AND `+where, until, id)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// emptied marks a row deleted and leaves it its owner and name.
const emptied = `data = jsonb_build_object('owner', data->>'owner', 'name', data->>'name'), deleted = true, updated_at = now()`

func scanRows(rows *sql.Rows) (ids []string, docs []json.RawMessage, err error) {
	defer rows.Close()
	for rows.Next() {
		var id string
		var doc []byte
		if err := rows.Scan(&id, &doc); err != nil {
			return nil, nil, err
		}
		ids, docs = append(ids, id), append(docs, doc)
	}
	return ids, docs, rows.Err()
}
