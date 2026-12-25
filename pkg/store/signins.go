package store

import (
	"context"
	"errors"
	"slices"
	"strings"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// EndSignIns ends what the account owner/name is signed in with: every session
// but keep (a session id, "" for none), and every grant with its refresh family.
// A delegated run (a "dl-" row) stays: a named client minted it for work already
// under way, and it ends at its own deadline with nothing to renew it. API keys
// are not sign-ins and stay.
//
// Call it in the transaction that changes the credential they were made with.
func EndSignIns(ctx context.Context, db orm.DB, owner, name, keep string) error {
	if owner == "" || name == "" {
		return nil
	}
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		if err := EndSessions(ctx, tx, owner, name, keep); err != nil {
			return err
		}
		rows := tx.Query("tokens").Filter("User=", owner+"/"+name)
		return Each(ctx, rows, func(key orm.Key, row *schema.Token) error {
			if row != nil && strings.HasPrefix(row.Name, "dl-") {
				return nil
			}
			return tx.Delete(ctx, key)
		})
	})
}

// EndSessions ends every session the account owner/name holds, in every
// application, but the one whose id is keep.
func EndSessions(ctx context.Context, db orm.DB, owner, name, keep string) error {
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		rows := tx.Query("sessions").Filter("Owner=", owner).Filter("Name=", name)
		return Each(ctx, rows, func(key orm.Key, row *schema.Session) error {
			// A row that cannot be decoded goes by its key.
			if row == nil {
				return tx.Delete(ctx, key)
			}
			s, err := orm.GetForUpdate[schema.Session](tx, key.Encode())
			if errors.Is(err, orm.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			held := len(s.SessionId)
			s.SessionId = slices.DeleteFunc(s.SessionId, func(sid string) bool { return sid != keep || keep == "" })
			if len(s.SessionId) == held {
				return nil
			}
			return s.Update()
		})
	})
}
