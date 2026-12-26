// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
)

// Open opens the IAM v2 entity store on the chosen backend. The returned
// orm.DB is identical across backends, so nothing downstream knows or cares
// which one is live:
//
//	sqlite    — embedded hanzoai/sqlite (default; the no-Postgres local path)
//	sql       — hanzoai/sql (Postgres fork) over ZAP; addr names it (default localhost:9651)
//	datastore — hanzoai/datastore (ClickHouse fork) over ZAP :9655
//
// This is the ONE store-open path: the serving binary (main.go) and the
// migrate-v1 tool both call it, so a migrated store and a served store share
// byte-for-byte identical open config (WAL, busy timeout) — a drift here would
// be a drift between what the migrator writes and what the server reads.
func Open(backend, path, addr string) (orm.DB, error) {
	db, err := Connect(backend, path, addr)
	if err != nil {
		return nil, err
	}
	// A store is served only once it is prepared (Prepare): a case-insensitive
	// lookup that cannot see every row would let a name be registered twice.
	if _, err := Prepare(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare the identity store: %w", err)
	}
	return db, nil
}

// ReadTimeout is how long a served store on a shared backend waits for one read
// outside a transaction. A read changes nothing, so a server that says nothing is
// given up on soon; a write, and everything in a transaction, waits as long as on
// any other open.
const ReadTimeout = 5 * time.Second

// Serve opens the store a process answers requests from: prepared as Open does
// it, and then, on a shared backend, with reads bounded by ReadTimeout. A copy, a
// comparison and a batch job read whole tables and use Open or Connect.
func Serve(backend, path, addr string) (orm.DB, error) {
	db, err := Open(backend, path, addr)
	if err != nil || !shared(backend) {
		return db, err
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	return ConnectServing(backend, path, addr)
}

// ConnectServing is Serve without preparing the store, for a replica that leaves
// that to the one that migrates.
func ConnectServing(backend, path, addr string) (orm.DB, error) {
	return connect(backend, path, addr, ReadTimeout)
}

func shared(backend string) bool { return backend == "sql" || backend == "datastore" }

// Connect opens the store on backend as Open does, and does not prepare it, so it
// writes nothing to it. It is for reading a store that must stay as it is, such as
// either side of a comparison; a store that will serve is opened with Open.
func Connect(backend, path, addr string) (orm.DB, error) {
	return connect(backend, path, addr, 0)
}

func connect(backend, path, addr string, read time.Duration) (orm.DB, error) {
	switch backend {
	case "", "sqlite":
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create db dir %q: %w", dir, err)
			}
		}
		db, err := orm.OpenSQLite(&ormdb.SQLiteDBConfig{
			Path:   path,
			Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
		})
		if err != nil {
			return nil, fmt.Errorf("open sqlite %q: %w", path, err)
		}
		return db, nil
	case "sql":
		// addr names the hanzoai/sql backend (e.g. sql://sql-0.sql.hanzo.svc:9651);
		// the caller resolves it, empty falls back to the orm localhost:9651 default.
		host, err := hostPort("sql", addr)
		if err != nil {
			return nil, err
		}
		return orm.OpenZap(&ormdb.ZapConfig{Addr: host, Backend: ormdb.ZapSQL, ReadTimeout: read, Report: report})
	case "datastore":
		host, err := hostPort("datastore", addr)
		if err != nil {
			return nil, err
		}
		return orm.OpenDatastore(&ormdb.ZapConfig{Addr: host, Backend: ormdb.ZapDatastore, ReadTimeout: read, Report: report})
	default:
		return nil, fmt.Errorf("unknown store backend %q (want sqlite, sql, or datastore)", backend)
	}
}

// report logs what a store statement failed with. The error a caller gets names
// only the statement, so no database text reaches a client through it.
func report(err error) {
	level := slog.LevelError
	// A transaction the database refused to serialize (40001, or 40P01 for a
	// deadlock) is run again, so one is not yet a failure.
	var state interface{ SQLState() string }
	if errors.As(err, &state) && (state.SQLState() == "40001" || state.SQLState() == "40P01") {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, "iam: store", "err", err)
}

// hostPort resolves a Hanzo SQL / datastore address to the address the ZAP
// transport dials. It accepts:
//   - bare host:port (or empty for the orm localhost default)
//   - plain scheme-qualified form (sql://host, datastore://host)
//   - Pure-PQ mTLS 1.3 ZAP schemes (sql+pq://, sql+purepq://, sql+pq+zt://,
//     sql+purepq+zt://, datastore+pq://, datastore+purepq://, datastore+pq+zt://,
//     datastore+purepq+zt://, zap+pq://, zap+purepq://, zap+pq+zt://, zap+purepq+zt://),
//     which are preserved so hanzo.ai/orm/db enforces fail-closed Pure-PQ mTLS 1.3
//
// It rejects wire schemes it forked from (postgres://, postgresql://, mysql://)
// and cross-backend mismatches.
func hostPort(scheme, addr string) (string, error) {
	if addr == "" {
		return "", nil
	}
	i := strings.Index(addr, "://")
	if i < 0 {
		return addr, nil
	}
	got := strings.ToLower(addr[:i])
	rest := addr[i+3:]
	switch got {
	case scheme:
		return rest, nil
	case "zap+pq", "zap+purepq", "zap+pq+zt", "zap+purepq+zt":
		return got + "://" + rest, nil
	case scheme + "+pq", scheme + "+purepq", scheme + "+pq+zt", scheme + "+purepq+zt":
		// hanzo.ai/orm/db.resolveZapTLSConfig recognizes sql+pq*:// and zap+pq*://.
		// Normalize datastore+pq*:// to zap+pq*:// so Pure-PQ mTLS 1.3 is enforced
		// identically for both sql and datastore backends.
		if scheme == "datastore" {
			return "zap" + got[len(scheme):] + "://" + rest, nil
		}
		return got + "://" + rest, nil
	default:
		return "", fmt.Errorf("store: %s backend is addressed as %s:// or %s+pq://, not %s://", scheme, scheme, scheme, got)
	}
}
