// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package faultdb is a store that does not answer chosen reads, or fails chosen
// writes, for tests.
package faultdb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"hanzo.ai/orm"
)

// DB passes everything to the store it wraps, except the reads Fail chose.
type DB struct {
	orm.DB

	mu     sync.Mutex
	kind   string
	value  string
	spare  int
	err    error
	failed int

	wkind string
	werr  error
	once  bool
	skip  int
}

// Commit is the kind FailOnce takes to refuse a commit.
const Commit = "commit"

// attempts is how often a transaction runs while it fails to serialize, as the
// sql store runs it.
const attempts = 5

// FailWrite makes every write of a kind return err. A nil err heals the store.
func (d *DB) FailWrite(kind string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wkind, d.werr, d.once, d.skip = kind, err, false, 0
}

// FailOnce makes the next write of a kind, or the next commit, return err, and
// no other.
func (d *DB) FailOnce(kind string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wkind, d.werr, d.once, d.skip = kind, err, true, 0
}

// FailAfter is [DB.FailOnce] for the write of a kind that follows skip of them.
func (d *DB) FailAfter(kind string, skip int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wkind, d.werr, d.once, d.skip = kind, err, true, skip
}

// Waiting reports whether a FailOnce has yet to be met.
func (d *DB) Waiting() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.once && d.werr != nil
}

func (d *DB) refused(kind string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.werr == nil || kind != d.wkind {
		return nil
	}
	if d.skip > 0 {
		d.skip--
		return nil
	}
	err := d.werr
	if d.once {
		d.werr = nil
	}
	return err
}

func (d *DB) Put(ctx context.Context, key orm.Key, src any) (orm.Key, error) {
	if err := d.refused(key.Kind()); err != nil {
		return nil, err
	}
	return d.DB.Put(ctx, key, src)
}

// A transaction opened inside one is the same transaction, refused by the same rule.
func (t inTx) RunInTransaction(_ context.Context, fn func(orm.DB) error) error { return fn(t) }

func (t inTx) RunInTransactionWith(_ context.Context, _ *orm.TxOptions, fn func(orm.DB) error) error {
	return fn(t)
}

func (d *DB) CreateIfAbsent(ctx context.Context, key orm.Key, src any) (bool, error) {
	if err := d.refused(key.Kind()); err != nil {
		return false, err
	}
	return d.DB.CreateIfAbsent(ctx, key, src)
}

func (t inTx) CreateIfAbsent(ctx context.Context, key orm.Key, src any) (bool, error) {
	if err := t.of.refused(key.Kind()); err != nil {
		return false, err
	}
	return t.DB.CreateIfAbsent(ctx, key, src)
}

func (t inTx) Put(ctx context.Context, key orm.Key, src any) (orm.Key, error) {
	if err := t.of.refused(key.Kind()); err != nil {
		return nil, err
	}
	return t.DB.Put(ctx, key, src)
}

func (d *DB) Delete(ctx context.Context, key orm.Key) error {
	if err := d.refused(key.Kind()); err != nil {
		return err
	}
	return d.DB.Delete(ctx, key)
}

func (t inTx) Delete(ctx context.Context, key orm.Key) error {
	if err := t.of.refused(key.Kind()); err != nil {
		return err
	}
	return t.DB.Delete(ctx, key)
}

// Fail makes every read of a kind return err: all of them when value is empty,
// else those filtering on value. spare reads are answered first. A nil err heals
// the store.
func (d *DB) Fail(kind, value string, spare int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kind, d.value, d.spare, d.err, d.failed = kind, value, spare, err, 0
}

// Failed is how many reads have been refused since the last Fail.
func (d *DB) Failed() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failed
}

func (d *DB) Query(kind string) orm.Query {
	return query{Query: d.DB.Query(kind), db: d, kind: kind}
}

// A transaction is the same store: its reads and writes are refused by the same
// rule.
func (d *DB) RunInTransaction(ctx context.Context, fn func(orm.DB) error) error {
	return again(func() error { return d.DB.RunInTransaction(ctx, d.within(fn)) })
}

func (d *DB) RunInTransactionWith(ctx context.Context, opts *orm.TxOptions, fn func(orm.DB) error) error {
	return again(func() error { return d.DB.RunInTransactionWith(ctx, opts, d.within(fn)) })
}

func (d *DB) within(fn func(orm.DB) error) func(orm.DB) error {
	return func(tx orm.DB) error {
		if err := fn(inTx{tx, d}); err != nil {
			return err
		}
		return d.refused(Commit)
	}
}

func again(run func() error) error {
	var err error
	for range attempts {
		if err = run(); !errors.Is(err, orm.ErrSerializationFailure) {
			break
		}
	}
	return err
}

type inTx struct {
	orm.DB
	of *DB
}

func (t inTx) Query(kind string) orm.Query {
	return query{Query: t.DB.Query(kind), db: t.of, kind: kind}
}

func (d *DB) refusal(kind, filters string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err == nil || !strings.Contains(kind, d.kind) || !strings.Contains(filters, d.value) {
		return nil
	}
	if d.spare > 0 {
		d.spare--
		return nil
	}
	d.failed++
	return d.err
}

type query struct {
	orm.Query
	db            *DB
	kind, filters string
}

func (q query) with(next orm.Query) query { q.Query = next; return q }

func (q query) Filter(f string, v any) orm.Query {
	q.filters += fmt.Sprintf(" %v", v)
	return q.with(q.Query.Filter(f, v))
}

// After keeps the refusal on a query walked in key order.
func (q query) After(id string) (orm.Query, error) {
	next, err := orm.After(q.Query, id)
	if err != nil {
		return nil, err
	}
	return q.with(next), nil
}
func (q query) Order(f string) orm.Query { return q.with(q.Query.Order(f)) }
func (q query) Limit(n int) orm.Query    { return q.with(q.Query.Limit(n)) }
func (q query) Offset(n int) orm.Query   { return q.with(q.Query.Offset(n)) }

func (q query) GetAll(ctx context.Context, dst any) ([]orm.Key, error) {
	if err := q.db.refusal(q.kind, q.filters); err != nil {
		return nil, err
	}
	return q.Query.GetAll(ctx, dst)
}

func (q query) ById(id string, dst any) (orm.Key, bool, error) {
	if err := q.db.refusal(q.kind, q.filters+" "+id); err != nil {
		return nil, false, err
	}
	return q.Query.ById(id, dst)
}

func (q query) First(dst any) (orm.Key, bool, error) {
	if err := q.db.refusal(q.kind, q.filters); err != nil {
		return nil, false, err
	}
	return q.Query.First(dst)
}
