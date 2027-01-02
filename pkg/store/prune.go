// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"

	"hanzo.ai/iam/pkg/schema"
)

// AuditKeep is how long an audit row stays in the store. Every count IAM takes
// from the trail looks back a day at most.
const AuditKeep = 90 * 24 * time.Hour

// privilegedWords mark an action or address of a row that the platform's own
// names do not, such as one carried over from an earlier IAM.
var privilegedWords = []string{
	"organization", "role", "permission", "user", "member", "password", "secret",
	"token", "key", "cert", "provider", "application", "ssh", "mfa", "impersonat", "admin",
}

// privileged reports whether an audit row records an act of authority, which is
// kept for good: every action the platform writes about itself (SuperAdmin,
// credentials, keys, memberships, admins, consent), anything done by or in the
// admin org, and anything whose action or address names what authority is made
// of. In doubt a row is kept.
func privileged(a *schema.AuditLog) bool {
	if schema.PlatformWritten(a.Action) || policy.IsReservedOrg(a.Owner) ||
		policy.IsReservedOrg(a.Organization) || strings.HasPrefix(a.User, policy.AdminOrg+"/") {
		return true
	}
	what, _, _ := strings.Cut(a.RequestUri, "?")
	what = strings.ToLower(a.Action + " " + strings.TrimPrefix(what, "/v1/iam/"))
	return slices.ContainsFunc(privilegedWords, func(w string) bool { return strings.Contains(what, w) })
}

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

// secretFields are left out of every copy: credentials, proofs and what a
// ceremony carried are of no use once a row is dead, and a file is no place for
// them.
var secretFields = []string{
	"accessToken", "refreshToken", "accessTokenHash", "refreshTokenHash", "code", "userCode",
	"codeChallenge", "nonce", "appNonce", "appState", "idpVerifier", "idpNonce", "bindHash",
	"reply", "payload", "digest",
}

// secretKeys mark a key inside an audit row's request or answer as secret.
var secretKeys = []string{"secret", "password", "token", "code", "key", "verifier", "digest", "credential"}

// pruneIndexes is what must be there before a pass over PostgreSQL starts.
var pruneIndexes = []index{
	{"idx_entities_kind", []string{"(kind)"}},
	{"idx_entities_parent", []string{"(parent_id)"}},
	familyIndex, lapseIndex("tokens"), lapseIndex("login_challenges"), lapseIndex("verifications"),
}

// unindexed is a store the orm cannot build an index on: its Index is not there
// to be found.
type unindexed struct{ ormdb.DB }

// OpenPrune opens the store for Prune, on a connection that never creates an
// index. "sqlite" opens the file at path. "sql" takes a postgres:// address and
// refuses to start while an index is missing; the pool it returns is the one the
// removal runs on.
func OpenPrune(ctx context.Context, backend, path, addr string) (orm.DB, *sql.DB, error) {
	switch backend {
	case "", "sqlite":
		sdb, err := ormdb.NewSQLiteDB(&ormdb.SQLiteDBConfig{
			Path:   path,
			Config: ormdb.SQLiteConfig{BusyTimeout: 5000, JournalMode: "WAL"},
		})
		if err != nil {
			return nil, nil, fmt.Errorf("open sqlite %q: %w", path, err)
		}
		return orm.AdaptDB(unindexed{sdb}), nil, nil
	case "sql":
		if !strings.HasPrefix(addr, "postgres://") && !strings.HasPrefix(addr, "postgresql://") {
			return nil, nil, errors.New("prune reads --store sql by a postgres:// address: the indexes cannot be checked over ZAP")
		}
		// The driver is linked as compare links it, so the serving binary holds
		// no PostgreSQL driver of IAM's.
		conn, err := sql.Open("pgx", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("prune reads PostgreSQL in a `-tags migration` build: %w", err)
		}
		// Looked for before the orm is laid over the pool, which would make a
		// missing base index itself.
		gone, err := missing(ctx, conn, pruneIndexes)
		if err == nil && len(gone) > 0 {
			err = fmt.Errorf("these indexes are missing or invalid, make them first (LLM.md): %s", strings.Join(gone, ", "))
		}
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		pdb, err := ormdb.AdaptSQLDB(conn)
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		return orm.AdaptDB(unindexed{pdb}), conn, nil
	}
	return nil, nil, fmt.Errorf("prune: unknown store backend %q (want sqlite or sql)", backend)
}

// doomed is a row to remove and the document it was judged by.
type doomed struct {
	key orm.Key
	doc json.RawMessage
}

// Prune counts the dead short-lived rows and the audit rows older than AuditKeep.
// With dir, it first appends each to dir/<kind>.jsonl, syncs the file, and only
// then removes the rows it wrote, a batch at a time. A run that stops part way is
// run again: what is in a file is not written twice. conn is the PostgreSQL pool
// of db, or nil.
func Prune(ctx context.Context, db orm.DB, conn *sql.DB, dir string, now time.Time) ([]Pruned, error) {
	if dir != "" {
		// Both calls: MkdirAll leaves a directory that is there as it was.
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.Chmod(dir, 0o700)); err != nil {
			return nil, err
		}
	}
	var out []Pruned
	for _, kind := range []string{"tokens", "login_challenges", "verifications", "challenges", "federation_states", "audit_logs"} {
		r, err := pruneKind(ctx, db, conn, dir, kind, now)
		out = append(out, r)
		if err != nil {
			return out, fmt.Errorf("prune %s: %w", kind, err)
		}
	}
	return out, nil
}

func pruneKind(ctx context.Context, db orm.DB, conn *sql.DB, dir, kind string, now time.Time) (Pruned, error) {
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
		var going []doomed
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
			going = append(going, doomed{key, docs[i]})
		}
		if len(going) > 0 {
			// On disk before anything is removed.
			if err := copied.file.Sync(); err != nil {
				return r, err
			}
			removed, err := drop(ctx, db, conn, kind, going, now)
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

// drop removes the rows of going that are still as they were judged, and reports
// how many. A row written since may be live, so it stays.
func drop(ctx context.Context, db orm.DB, conn *sql.DB, kind string, going []doomed, now time.Time) (int, error) {
	n := 0
	if conn != nil {
		// A statement a row, on the pool: an orm transaction here holds the
		// lock every writer of the store waits on.
		for _, d := range going {
			res, err := conn.ExecContext(ctx, `UPDATE _entities SET `+emptied+
				` WHERE id = $1::text AND kind = $2::text AND deleted = false AND data = $3::jsonb`,
				d.key.Encode(), kind, string(d.doc))
			if err != nil {
				return n, err
			}
			c, err := res.RowsAffected()
			if err != nil {
				return n, err
			}
			n += int(c)
		}
		return n, nil
	}
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		n = 0
		for _, d := range going {
			var doc json.RawMessage
			if err := tx.GetForUpdate(ctx, d.key, &doc); err != nil {
				if orm.IsNotFound(err) {
					continue
				}
				return err
			}
			if kind != "audit_logs" {
				end, err := ends[kind](doc)
				if err != nil || !lapsed(end, now) {
					continue
				}
			}
			if err := remove(ctx, tx, d.key, doc); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// remove empties the row at key down to its owner and name, then deletes it.
func remove(ctx context.Context, tx orm.DB, key orm.Key, doc json.RawMessage) error {
	var id struct {
		Owner string `json:"owner"`
		Name  string `json:"name"`
	}
	if err := json.Unmarshal(doc, &id); err != nil {
		return err
	}
	blank, err := json.Marshal(id)
	if err != nil {
		return err
	}
	if _, err := tx.Put(ctx, key, json.RawMessage(blank)); err != nil {
		return err
	}
	return tx.Delete(ctx, key)
}

// prunable is judge for a whole-table pass, which also takes old audit rows.
func prunable(ctx context.Context, db orm.DB, kind string, doc json.RawMessage, now time.Time, families, held map[string]bool) (bool, error) {
	if kind == "audit_logs" {
		return oldRecord(ctx, db, doc, now, held)
	}
	members := func(ctx context.Context, id string) ([]json.RawMessage, error) {
		var docs []json.RawMessage
		_, err := db.Query("tokens").Filter("RefreshFamily=", id).Limit(familyRows).GetAll(ctx, &docs)
		if errors.Is(err, orm.ErrNotFound) {
			err = nil
		}
		return docs, err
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
				if gone, _, err = judgeFamily(ctx, t.RefreshFamily, now, members); err != nil {
					return false, err
				}
				families[t.RefreshFamily] = gone
			}
			return gone, nil
		}
	}
	gone, _, err := judge(ctx, kind, doc, now, members)
	return gone, err
}

// oldRecord reports whether an audit row is older than AuditKeep and may go.
// The record of a privileged act never does (privileged). A row is also what keeps the name of an
// organization from being taken again (OrgHeld), so one naming an organization
// goes only when something else keeps the name: its tombstone, or its row with a
// founder.
func oldRecord(ctx context.Context, db orm.DB, doc json.RawMessage, now time.Time, held map[string]bool) (bool, error) {
	var a schema.AuditLog
	if err := json.Unmarshal(doc, &a); err != nil || privileged(&a) {
		return false, nil
	}
	at, err := time.Parse(time.RFC3339, a.CreatedTime)
	if err != nil || !now.After(at.Add(AuditKeep)) {
		return false, nil
	}
	for _, name := range []string{a.Owner, a.Organization} {
		if name == "" {
			continue
		}
		ok, known := held[name]
		if !known {
			n, err := orm.TypedQuery[schema.Tombstone](db).Filter("Name=", name).Count(ctx)
			if err != nil && !errors.Is(err, orm.ErrNotFound) {
				return false, err
			}
			ok = n > 0
			if !ok {
				orgs, err := orm.TypedQuery[schema.Organization](db).Filter("Name=", name).GetAll(ctx)
				if err != nil && !errors.Is(err, orm.ErrNotFound) {
					return false, err
				}
				ok = slices.ContainsFunc(orgs, func(o *schema.Organization) bool { return o.Founder != "" })
			}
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
	if err := f.Chmod(0o600); err != nil {
		f.Close()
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

// add appends one record as a line {"id":…,"doc":…}, once, without its
// secrets. The name of a short-lived row can itself be the credential (a code, a
// nonce, a state), so id and name are written as their hash.
func (a *archive) add(id, kind string, doc json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(doc, &fields); err != nil {
		return err
	}
	for _, f := range secretFields {
		delete(fields, f)
	}
	if kind == "audit_logs" {
		redactRecord(fields)
	} else {
		// The stored id is the key, which holds the name.
		delete(fields, "id")
		id = hashed(id)
		var name string
		if json.Unmarshal(fields["name"], &name) == nil {
			fields["name"], _ = json.Marshal(hashed(name))
		}
	}
	doc, err := json.Marshal(fields)
	if err != nil {
		return err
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

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// redactRecord takes the secrets out of an audit row: the query of its address,
// and the secret keys of a request or answer that is a JSON object or list. Any
// other body is not copied, only its length and hash.
func redactRecord(fields map[string]json.RawMessage) {
	var uri string
	if json.Unmarshal(fields["requestUri"], &uri) == nil {
		path, _, _ := strings.Cut(uri, "?")
		fields["requestUri"], _ = json.Marshal(path)
	}
	for _, f := range []string{"object", "response"} {
		var text string
		var v any
		if json.Unmarshal(fields[f], &text) != nil || text == "" {
			delete(fields, f)
			continue
		}
		ok := json.Unmarshal([]byte(text), &v) == nil
		switch v.(type) {
		case map[string]any, []any:
		default:
			ok = false
		}
		if !ok {
			fields[f], _ = json.Marshal(fmt.Sprintf("length=%d sha256=%s", len(text), hashed(text)))
			continue
		}
		redact(v)
		bare, err := json.Marshal(v)
		if err != nil {
			delete(fields, f)
			continue
		}
		fields[f], _ = json.Marshal(string(bare))
	}
}

func redact(v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, inner := range v {
			if slices.ContainsFunc(secretKeys, func(s string) bool { return strings.Contains(strings.ToLower(k), s) }) {
				delete(v, k)
				continue
			}
			redact(inner)
		}
	case []any:
		for _, inner := range v {
			redact(inner)
		}
	}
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
