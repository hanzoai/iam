// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// script is a database/sql connection that answers the statements reap sends and
// keeps what it was sent. No PostgreSQL runs in this suite, so these tests hold
// what reap asks and decides, not that the server accepts the text.
type script struct {
	defs    map[string]string // index name to definition; absent is no index
	invalid bool
	dead    [][]driver.Value // rows the take returns
	members [][]driver.Value // rows a family read returns
	queries []string
	execs   []string
}

func (s *script) Connect(context.Context) (driver.Conn, error) { return s, nil }
func (s *script) Driver() driver.Driver                        { return nil }
func (s *script) Prepare(string) (driver.Stmt, error)          { return nil, driver.ErrSkip }
func (s *script) Close() error                                 { return nil }
func (s *script) Begin() (driver.Tx, error)                    { return s, nil }
func (s *script) Commit() error                                { return nil }
func (s *script) Rollback() error                              { return nil }

func (s *script) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	s.queries = append(s.queries, q)
	switch {
	case strings.Contains(q, "pg_index"):
		def, ok := s.defs[args[0].Value.(string)]
		if !ok {
			return &answer{cols: 2}, nil
		}
		return &answer{cols: 2, rows: [][]driver.Value{{!s.invalid, def}}}, nil
	case strings.Contains(q, "SKIP LOCKED"):
		return &answer{cols: 2, rows: s.dead}, nil
	}
	return &answer{cols: 2, rows: s.members}, nil
}

func (s *script) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	s.execs = append(s.execs, q)
	return driver.RowsAffected(1), nil
}

type answer struct {
	cols int
	rows [][]driver.Value
}

func (a *answer) Columns() []string { return make([]string, a.cols) }
func (a *answer) Close() error      { return nil }
func (a *answer) Next(dst []driver.Value) error {
	if len(a.rows) == 0 {
		return io.EOF
	}
	copy(dst, a.rows[0])
	a.rows = a.rows[1:]
	return nil
}

// made is the definitions PostgreSQL reports for the indexes LLM.md makes.
func made() map[string]string {
	lapse := func(kind string) string {
		return `CREATE INDEX idx_` + kind + `_lapse ON public._entities USING btree ((((data ->> 'lapse'::text))) COLLATE "C") WHERE ((kind = '` + kind + `'::text) AND (deleted = false))`
	}
	return map[string]string{
		"idx_tokens_lapse":         lapse("tokens"),
		"idx_tokens_refreshFamily": `CREATE INDEX "idx_tokens_refreshFamily" ON public._entities USING btree (((data ->> 'refreshFamily'::text))) WHERE ((kind = 'tokens'::text) AND (deleted = false))`,
	}
}

func run(t *testing.T, s *script, now time.Time) {
	t.Helper()
	db := sql.OpenDB(s)
	defer db.Close()
	if err := reap(context.Background(), db, "tokens", now); err != nil {
		t.Fatal(err)
	}
}

func TestReapDoesNothingWithoutItsIndexes(t *testing.T) {
	plain := made()
	plain["idx_tokens_lapse"] = strings.Replace(plain["idx_tokens_lapse"], ` COLLATE "C"`, "", 1)
	short := made()
	delete(short, "idx_tokens_refreshFamily")
	for name, s := range map[string]*script{
		"none":            {},
		"one missing":     {defs: short},
		"wrong collation": {defs: plain},
		"invalid":         {defs: made(), invalid: true},
	} {
		run(t, s, base)
		for _, q := range s.queries {
			if !strings.Contains(q, "pg_index") {
				t.Errorf("%s: read the table: %s", name, q)
			}
		}
		if len(s.execs) != 0 {
			t.Errorf("%s: wrote: %v", name, s.execs)
		}
	}
}

func TestReapRemovesOnlyTheDead(t *testing.T) {
	now := base.Add(10 * Grace)
	row := func(tok schema.Token) []driver.Value {
		return []driver.Value{"admin/" + tok.Name, []byte(encoded(t, &tok))}
	}
	old := refresh("r1", "", base.Unix())
	for name, c := range map[string]struct {
		s       *script
		removed bool
	}{
		"dead":          {&script{dead: [][]driver.Value{row(old)}}, true},
		"inside grace":  {&script{dead: [][]driver.Value{row(refresh("r", "", now.Add(-Grace).Unix()))}}, false},
		"no expiry":     {&script{dead: [][]driver.Value{row(refresh("r", "", 0))}}, false},
		"dead family":   {&script{dead: [][]driver.Value{row(refresh("r1", "f", base.Unix()))}, members: [][]driver.Value{row(refresh("r1", "f", base.Unix()))}}, true},
		"live relative": {&script{dead: [][]driver.Value{row(refresh("r1", "f", base.Unix()))}, members: [][]driver.Value{row(refresh("r2", "f", now.Unix()))}}, false},
	} {
		c.s.defs = made()
		run(t, c.s, now)
		if len(c.s.execs) != 1 {
			t.Fatalf("%s: %d writes", name, len(c.s.execs))
		}
		if got := strings.Contains(c.s.execs[0], "deleted = true"); got != c.removed {
			t.Errorf("%s: removed = %v: %s", name, got, c.s.execs[0])
		}
	}
}
