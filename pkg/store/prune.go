// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// AuditKeep is how long an audit row stays in the store. Every count IAM takes
// from the trail looks back a day at most.
const AuditKeep = 90 * 24 * time.Hour

// pruneRows is how many rows are read, written out and removed at a time.
const pruneRows = 200

// Pruned is what Prune found and did for one kind.
type Pruned struct {
	Kind    string
	Rows    int    // rows read
	Dead    int    // rows that may go
	Removed int    // rows removed by this run
	File    string // the copy, "" when only counting
	Lines   int    // records in the copy, this run's and earlier ones'
	SHA256  string // of the whole file
}

// secretFields are left out of a copy: a token's credentials are of no use once
// it is dead, and a file is no place for them.
var secretFields = []string{"accessToken", "refreshToken", "code", "userCode"}

// Prune counts the dead short-lived rows and the audit rows older than AuditKeep.
// With dir, it first appends each to dir/<kind>.jsonl, syncs the file, and only
// then removes the rows it wrote, a batch a transaction. A run that stops part
// way is run again: what is in a file is not written twice.
func Prune(ctx context.Context, db orm.DB, dir string, now time.Time) ([]Pruned, error) {
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	var out []Pruned
	for _, kind := range []string{"tokens", "login_challenges", "verifications", "challenges", "federation_states", "audit_logs"} {
		r, err := pruneKind(ctx, db, dir, kind, now)
		out = append(out, r)
		if err != nil {
			return out, fmt.Errorf("prune %s: %w", kind, err)
		}
	}
	return out, nil
}

func pruneKind(ctx context.Context, db orm.DB, dir, kind string, now time.Time) (Pruned, error) {
	r := Pruned{Kind: kind}
	var copied *archive
	if dir != "" {
		r.File = filepath.Join(dir, kind+".jsonl")
		a, err := openArchive(r.File)
		if err != nil {
			return r, err
		}
		defer a.file.Close()
		copied = a
	}
	// A family's verdict holds for the run: a dead one cannot come back, and its
	// earlier members being removed must not change what is said of the rest.
	families := map[string]bool{}
	held := map[string]bool{}
	for last := ""; ; {
		q, err := after(db.Query(kind), last)
		if err != nil {
			return r, err
		}
		var docs []json.RawMessage
		keys, err := q.Limit(pruneRows).GetAll(ctx, &docs)
		if err != nil && !errors.Is(err, orm.ErrNotFound) {
			return r, err
		}
		if len(keys) != len(docs) {
			return r, fmt.Errorf("%d keys for %d rows", len(keys), len(docs))
		}
		var going []orm.Key
		for i, key := range keys {
			r.Rows++
			gone, err := prunable(ctx, db, kind, docs[i], now, families, held)
			if err != nil {
				return r, err
			}
			if !gone {
				continue
			}
			r.Dead++
			if copied == nil {
				continue
			}
			if err := copied.add(key.Encode(), kind, docs[i]); err != nil {
				return r, err
			}
			going = append(going, key)
		}
		if len(going) > 0 {
			// On disk before anything is removed.
			if err := copied.file.Sync(); err != nil {
				return r, err
			}
			removed := 0
			err := db.RunInTransaction(ctx, func(tx orm.DB) error {
				removed = 0
				for _, key := range going {
					var doc json.RawMessage
					if err := tx.GetForUpdate(ctx, key, &doc); err != nil {
						if orm.IsNotFound(err) {
							continue
						}
						return err
					}
					// Judged again under the lock: a row written since it was read
					// may be live.
					if kind != "audit_logs" {
						end, err := ends[kind](doc)
						if err != nil || !lapsed(end, now) {
							continue
						}
					}
					if err := remove(ctx, tx, key, doc); err != nil {
						return err
					}
					removed++
				}
				return nil
			})
			if err != nil {
				return r, err
			}
			r.Removed += removed
		}
		if len(keys) < pruneRows {
			break
		}
		last = keys[len(keys)-1].Encode()
	}
	if copied != nil {
		r.Lines = copied.lines
		sum, err := fileSHA256(r.File)
		if err != nil {
			return r, err
		}
		r.SHA256 = sum
	}
	return r, nil
}

// prunable is judge for a whole-table pass, which also takes old audit rows.
func prunable(ctx context.Context, db orm.DB, kind string, doc json.RawMessage, now time.Time, families, held map[string]bool) (bool, error) {
	if kind == "audit_logs" {
		return oldRecord(ctx, db, doc, now, held)
	}
	if kind == "tokens" {
		var t schema.Token
		if err := json.Unmarshal(doc, &t); err != nil {
			return false, nil
		}
		if t.RefreshFamily != "" && lapsed(t.End(), now) {
			gone, known := families[t.RefreshFamily]
			if !known {
				var err error
				if gone, _, err = judgeFamily(ctx, db, t.RefreshFamily, now); err != nil {
					return false, err
				}
				families[t.RefreshFamily] = gone
			}
			return gone, nil
		}
	}
	gone, _, err := judge(ctx, db, kind, doc, now)
	return gone, err
}

// oldRecord reports whether an audit row is older than AuditKeep and may go. A
// row is also what keeps the name of an organization from being taken again
// (OrgHeld), so one naming an organization that has neither a row nor a
// tombstone stays.
func oldRecord(ctx context.Context, db orm.DB, doc json.RawMessage, now time.Time, held map[string]bool) (bool, error) {
	var a schema.AuditLog
	if err := json.Unmarshal(doc, &a); err != nil {
		return false, nil
	}
	at, err := time.Parse(time.RFC3339, a.CreatedTime)
	if err != nil || !now.After(at.Add(AuditKeep)) {
		return false, nil
	}
	for _, name := range []string{a.Owner, a.Organization} {
		if name == "" || policy.IsReservedOrg(name) {
			continue
		}
		ok, known := held[name]
		if !known {
			n, err := orm.TypedQuery[schema.Organization](db).Filter("Name=", name).Count(ctx)
			if err != nil && !errors.Is(err, orm.ErrNotFound) {
				return false, err
			}
			if n == 0 {
				n, err = orm.TypedQuery[schema.Tombstone](db).Filter("Name=", name).Count(ctx)
				if err != nil && !errors.Is(err, orm.ErrNotFound) {
					return false, err
				}
			}
			ok = n > 0
			held[name] = ok
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// archive is one kind's copy file, appended to across runs.
type archive struct {
	file  *os.File
	seen  map[[32]byte]bool
	lines int
}

// openArchive opens path for appending, reading what it already holds. A last
// line a stopped run left unfinished is cut off: its row was not removed.
func openArchive(path string) (*archive, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	a := &archive{file: f, seen: map[[32]byte]bool{}}
	var whole int64
	for r := bufio.NewReader(f); ; {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			f.Close()
			return nil, err
		}
		whole += int64(len(line))
		a.seen[sha256.Sum256(line)] = true
		a.lines++
	}
	if err := f.Truncate(whole); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(whole, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		f.Close()
		return nil, err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
}

// add appends one record as a line {"id":…,"doc":…}, once.
func (a *archive) add(id, kind string, doc json.RawMessage) error {
	if kind == "tokens" {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(doc, &fields); err != nil {
			return err
		}
		for _, f := range secretFields {
			delete(fields, f)
		}
		bare, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		doc = bare
	}
	var line bytes.Buffer
	if err := json.NewEncoder(&line).Encode(struct {
		ID  string          `json:"id"`
		Doc json.RawMessage `json:"doc"`
	}{id, doc}); err != nil {
		return err
	}
	sum := sha256.Sum256(line.Bytes())
	if a.seen[sum] {
		return nil
	}
	if _, err := a.file.Write(line.Bytes()); err != nil {
		return err
	}
	a.seen[sum] = true
	a.lines++
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
