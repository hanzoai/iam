// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// This file says when a short-lived row is dead; reap.go removes dead rows
// after writes and prune.go is the operator's pass over the rest.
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
// with no row is refused. The store's Delete marks a row and keeps it, so a
// removal first rewrites the row with its owner and name alone.

// Grace is how long past its End a row is kept.
const Grace = 24 * time.Hour

// familyRows is the largest family read to judge a token. A larger one is kept.
const familyRows = 5000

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

// family reads every stored token of a refresh family, familyRows at most.
type family func(ctx context.Context, id string) ([]json.RawMessage, error)

// judge says whether the row of kind stored as doc is dead at now, and when it is
// not, the Lapse to look at it again ("" for never). A row that cannot be read is
// kept.
func judge(ctx context.Context, kind string, doc json.RawMessage, now time.Time, members family) (bool, string, error) {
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
	if err := json.Unmarshal(doc, &t); err != nil {
		return false, "", nil
	}
	if t.RefreshFamily == "" {
		return true, "", nil
	}
	return judgeFamily(ctx, t.RefreshFamily, now, members)
}

// judgeFamily is judge for a dead token of a refresh family: dead only when every
// token of the family is.
func judgeFamily(ctx context.Context, id string, now time.Time, members family) (bool, string, error) {
	all, err := members(ctx, id)
	if err != nil {
		return false, "", err
	}
	if len(all) >= familyRows {
		return false, schema.Stamp(now.Add(Grace).Unix()), nil
	}
	var latest int64
	for _, doc := range all {
		end, err := ends["tokens"](doc)
		if err != nil || end <= 0 {
			return false, schema.Stamp(now.Add(30 * Grace).Unix()), nil
		}
		latest = max(latest, end)
	}
	if !lapsed(latest, now) {
		return false, schema.Stamp(latest), nil
	}
	return true, "", nil
}
