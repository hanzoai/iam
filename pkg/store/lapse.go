// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// Dead short-lived rows are removed by the writes of their own kind: Reap, a few
// rows a call, found by the index on Lapse. Prune (prune.go) takes what no write
// reaches, such as rows written before Lapse.
//
// A row is dead Grace after its End. The longest look back at an ended row is the
// count of wrong second factors (15 minutes), and a used authenticator step
// stays acceptable for under two; a day covers both and any clock difference
// between replicas.
//
// A refresh token is not dead while any token of its family is not. A rotated
// token is kept so that presenting it again revokes the family, which matters
// for as long as the family has a token to revoke.
//
// Removal of a token or a code is what revocation already is here: a credential
// with no row is refused.
//
// The store's Delete marks a row and keeps it, so a removal first rewrites the
// row with its key alone.

// Grace is how long past its End a row is kept.
const Grace = 24 * time.Hour

const (
	// reapRows is how many rows one write looks at.
	reapRows = 4
	// familyRows is the largest family read to judge a token. A larger one is
	// kept.
	familyRows = 5000
)

func lapsed(end int64, now time.Time) bool {
	return end > 0 && now.Unix() > end+int64(Grace/time.Second)
}

// ended is a row that can say when it ends (schema/lapse.go).
type ended[T any] interface {
	*T
	End() int64
}

func endOf[T any, P ended[T]](doc json.RawMessage) (int64, error) {
	v := P(new(T))
	if err := json.Unmarshal(doc, v); err != nil {
		return 0, err
	}
	return v.End(), nil
}

// ends reads the End of a stored row of each short-lived kind.
var ends = map[string]func(json.RawMessage) (int64, error){
	"tokens":            endOf[schema.Token],
	"login_challenges":  endOf[schema.LoginChallenge],
	"verifications":     endOf[schema.VerificationRecord],
	"challenges":        endOf[schema.Challenge],
	"federation_states": endOf[schema.FederationState],
}

// judge says whether the row of kind stored as doc is dead at now, and when it is
// not, the Lapse to look at it again ("" for never). A row that cannot be read is
// kept.
func judge(ctx context.Context, db orm.DB, kind string, doc json.RawMessage, now time.Time) (bool, string, error) {
	end, err := ends[kind](doc)
	if err != nil || end <= 0 {
		return false, "", nil
	}
	if !lapsed(end, now) {
		return false, schema.Stamp(end), nil
	}
	if kind != "tokens" {
		return true, "", nil
	}
	var t schema.Token
	if err := json.Unmarshal(doc, &t); err != nil || t.RefreshFamily == "" {
		return err == nil, "", nil
	}
	return judgeFamily(ctx, db, t.RefreshFamily, now)
}

// judgeFamily is judge for a dead token of a refresh family: dead only when every
// token of the family is.
func judgeFamily(ctx context.Context, db orm.DB, family string, now time.Time) (bool, string, error) {
	// A live family usually has a member whose Lapse says so: one row answers.
	live, err := orm.TypedQuery[schema.Token](db).
		Filter("RefreshFamily=", family).
		Filter("Lapse>=", schema.Stamp(now.Add(-Grace).Unix())).
		Limit(1).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return false, "", err
	}
	if len(live) > 0 {
		return false, live[0].Lapse, nil
	}
	// None says so. Only reading every member says the family is dead.
	all, err := orm.TypedQuery[schema.Token](db).
		Filter("RefreshFamily=", family).Limit(familyRows).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return false, "", err
	}
	if len(all) >= familyRows {
		return false, schema.Stamp(now.Add(Grace).Unix()), nil
	}
	for _, m := range all {
		end := m.End()
		if end <= 0 {
			return false, schema.Stamp(now.Add(30 * Grace).Unix()), nil
		}
		if !lapsed(end, now) {
			return false, schema.Stamp(end), nil
		}
	}
	return true, "", nil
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

// relapse writes until as the Lapse of the row at key, changing nothing else.
func relapse(ctx context.Context, tx orm.DB, key orm.Key, doc json.RawMessage, until string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(doc, &fields); err != nil {
		return err
	}
	v, err := json.Marshal(until)
	if err != nil {
		return err
	}
	fields["lapse"] = v
	out, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = tx.Put(ctx, key, json.RawMessage(out))
	return err
}

// Reap removes up to reapRows dead rows of kind. A write of that kind calls it
// after it has committed, never inside its transaction. It returns nothing: the
// write has happened, and what this leaves the next call takes.
func Reap(ctx context.Context, db orm.DB, kind string, now time.Time) {
	if err := reap(ctx, db, kind, now); err != nil {
		slog.Warn("iam: dead rows were not removed", "kind", kind, "err", err)
	}
}

func reap(ctx context.Context, db orm.DB, kind string, now time.Time) error {
	var docs []json.RawMessage
	keys, err := db.Query(kind).
		Filter("Lapse>", "").
		Filter("Lapse<", schema.Stamp(now.Add(-Grace).Unix())).
		Limit(reapRows).
		GetAll(ctx, &docs)
	if errors.Is(err, orm.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, key := range keys {
		// A transaction a row, so that one refused costs only itself.
		err := db.RunInTransaction(ctx, func(tx orm.DB) error {
			var doc json.RawMessage
			if err := tx.GetForUpdate(ctx, key, &doc); err != nil {
				if orm.IsNotFound(err) {
					return nil
				}
				return err
			}
			gone, until, err := judge(ctx, tx, kind, doc, now)
			if err != nil {
				return err
			}
			if gone {
				return remove(ctx, tx, key, doc)
			}
			return relapse(ctx, tx, key, doc, until)
		})
		if err != nil {
			return err
		}
	}
	return nil
}
