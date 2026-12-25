// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// Act is one act of the admin lifecycle — a grant, a revoke, an invitation that
// carries a role, a removal, a void — as its audit row records it: who acted, in
// which org, why, and on which request.
//
// Org is the org acted in, and the row is filed under it, so that org's admins
// read it at GET /v1/iam/audit-logs. Actor is "<org>/<name>" for a person,
// "app:<owner>/<name>" for a confidential client, "service" for the operator's
// service token, and "" for the host's own in-process write.
type Act struct {
	Actor, Org, Reason, Request, IP, Method, URI string
}

// Row is the audit row for act under action. object names what was acted on
// (target, from, to, ...); the reason and the request id are added to it.
func (a Act) Row(action string, object map[string]any) *schema.AuditLog {
	object["reason"] = a.Reason
	object["request"] = a.Request
	b, _ := json.Marshal(object)
	return &schema.AuditLog{
		Owner: a.Org, Organization: a.Org, User: a.Actor, ClientIp: a.IP,
		Method: a.Method, RequestUri: a.URI, Action: action, Object: string(b), StatusCode: 200,
	}
}

// Void ends what the account owner/name is signed in with: it lost authority
// (demoted from org admin, or removed from an org) or its password changed. keep
// is the session id that stays, "" for none. Two writes, whatever number of
// tokens the account holds:
//
//   - Epoch moves to now, so every token issued to the account at or before this
//     second fails schema.User.Voids: IAM's bearer check, every grant that reads
//     a token row (Voided), and any relying party that asks the account. The
//     rows stay. A delegated run is exempt (Voided).
//   - Its sign-in sessions end, all but keep, so a browser is asked to sign in
//     again rather than silently minting a fresh token.
//
// API keys are not sign-ins and stay. The writes and the ActionVoid audit row are
// made on db, so a caller passing its transaction gets all of it or none. An
// account with no row holds nothing to void.
func Void(ctx context.Context, db orm.DB, owner, name, keep string, act Act) error {
	u, err := GetUserByName(ctx, db, owner, name)
	if err != nil || u == nil {
		return err
	}
	fresh, err := orm.GetForUpdate[schema.User](db, u.Key().Encode())
	if err != nil {
		return err
	}
	// The time is read under the lock, so it is not before the since of any grant
	// Hold let through ahead of this.
	fresh.Epoch = max(time.Now().Unix(), fresh.Epoch)
	if err := fresh.UpdateCtx(ctx); err != nil {
		return err
	}
	ended, err := EndSessions(ctx, db, fresh.Owner, fresh.Name, keep)
	if err != nil {
		return err
	}
	return Append(ctx, db, act.Row(schema.ActionVoid, map[string]any{
		"target": fresh.Owner + "/" + fresh.Name, "epoch": fresh.Epoch, "sessions": ended,
	}))
}

// ErrVoided refuses a session or a grant for an account that voided its
// sign-ins since the person was proven (Hold).
var ErrVoided = errors.New("iam: the account ended its sign-ins since this one began")

// Hold locks the account row of subject ("owner/name") for the transaction tx and
// is ErrVoided when the account voided since (Unix seconds): the start of the
// request that proved the person, taken before the account was read, or Issued of
// the row being redeemed. Whoever writes a session or a grant for a person calls
// it in the transaction that writes, so the write and Void take turns on one row.
// A subject with no account row holds nothing.
func Hold(ctx context.Context, tx orm.DB, subject string, since int64) error {
	owner, name, ok := strings.Cut(subject, "/")
	if !ok || owner == "" || name == "" {
		return nil
	}
	u, err := GetUserByName(ctx, tx, owner, name)
	if err != nil || u == nil {
		return err
	}
	fresh, err := orm.GetForUpdate[schema.User](tx, u.Key().Encode())
	if err != nil {
		return err
	}
	if fresh.Voids(since) {
		return ErrVoided
	}
	return nil
}

// ClockSkew is how far apart the servers' clocks may be.
const ClockSkew = 250 * time.Millisecond

// PastVoid returns once the clock is ClockSkew into a later second than the call.
// Void refuses what is issued in its own second, so a request that changed a
// password answers only after this, and what the person does next holds on a
// server whose clock is behind this one's.
func PastVoid() {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + ClockSkew)))
}

// KeepEpoch locks u's stored row and carries its Epoch onto u, for a write of a
// whole row read earlier: the epoch never goes back. Call it in the transaction
// that writes u.
func KeepEpoch(ctx context.Context, tx orm.DB, u *schema.User) error {
	fresh, err := orm.GetForUpdate[schema.User](tx, u.Key().Encode())
	if err != nil {
		return err
	}
	u.Epoch = max(u.Epoch, fresh.Epoch)
	return nil
}

// Voided reports whether the account row was issued to has voided it since
// (Void). A delegated run (a "dl-" row) is never voided: a named client minted it
// for work already under way, and it ends at its own deadline.
func Voided(ctx context.Context, db orm.DB, row *schema.Token) (bool, error) {
	if row == nil || strings.HasPrefix(row.Name, "dl-") {
		return false, nil
	}
	owner, name, ok := strings.Cut(row.User, "/")
	if !ok || owner == "" || name == "" {
		return false, nil
	}
	u, err := GetUserByName(ctx, db, owner, name)
	if err != nil {
		return false, err
	}
	return u.Voids(row.Issued()), nil
}

// EndSessions ends every session the account owner/name holds, in every
// application, but the one whose id is keep, and reports how many it ended.
func EndSessions(ctx context.Context, db orm.DB, owner, name, keep string) (int, error) {
	var ended int
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		ended = 0
		return Each(ctx, tx, func(q orm.DB) orm.Query {
			return q.Query("sessions").Filter("Owner=", owner).Filter("Name=", name)
		}, func(tx orm.DB, page []Row[schema.Session]) error {
			for _, row := range page {
				// A row that cannot be decoded goes by its key.
				if row.Val == nil {
					if err := tx.Delete(ctx, row.Key); err != nil {
						return err
					}
					continue
				}
				s, err := orm.GetForUpdate[schema.Session](tx, row.Key.Encode())
				if errors.Is(err, orm.ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				held := len(s.SessionId)
				s.SessionId = slices.DeleteFunc(s.SessionId, func(sid string) bool { return keep == "" || sid != keep })
				if len(s.SessionId) == held {
					continue
				}
				ended += held - len(s.SessionId)
				if err := s.Update(); err != nil {
					return err
				}
			}
			return nil
		})
	})
	return ended, err
}

// LockOrg takes a row lock on org's Organization record inside the caller's
// transaction so concurrent admin demotions and removals serialize their
// last-admin checks. A missing Organization row (a minimal store, or a deployment
// that never filed the admin org's) is a no-op: the store serializes its own write
// transactions, and the check that follows the lock still runs in the same one.
func LockOrg(ctx context.Context, db orm.DB, org string) error {
	if org == "" {
		return nil
	}
	o, err := GetOrganizationByName(ctx, db, org)
	if err != nil || o == nil {
		return err
	}
	_, err = orm.GetForUpdate[schema.Organization](db, o.Key().Encode())
	if errors.Is(err, orm.ErrNotFound) {
		return nil
	}
	return err
}

// SuperAdmins lists the live people who are SuperAdmins, as "<owner>/<name>": the
// accounts of the admin org that hold its admin flag (schema.User.SuperAdmin). A
// membership of the admin org held from elsewhere is not one, so it is not counted.
// A forbidden or deleted account holds the flag and signs in nowhere, so it leaves
// nobody to run the platform and is not counted either.
func SuperAdmins(ctx context.Context, db orm.DB) ([]string, error) {
	rows, err := orm.TypedQuery[schema.User](db).Filter("Owner=", policy.AdminOrg).Filter("IsAdmin=", true).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return nil, err
	}
	var out []string
	for _, u := range rows {
		if u != nil && u.SuperAdmin() && !u.IsForbidden && !u.IsDeleted {
			out = append(out, u.Owner+"/"+u.Name)
		}
	}
	return out, nil
}

// Admins lists the live people who administer org, as "<owner>/<name>": accounts
// that live in org with the org-admin flag, and accounts holding an org-wide
// admin or owner membership of it. A machine, a forbidden or a deleted account
// administers nothing, so none is counted. It is what the last-admin rule counts.
func Admins(ctx context.Context, db orm.DB, org string) ([]string, error) {
	if org == "" {
		return nil, nil
	}
	var out []string
	add := func(u *schema.User) {
		if u == nil || u.Machine() || u.IsForbidden || u.IsDeleted {
			return
		}
		id := u.Owner + "/" + u.Name
		for _, have := range out {
			if have == id {
				return
			}
		}
		out = append(out, id)
	}
	home, err := orm.TypedQuery[schema.User](db).Filter("Owner=", org).Filter("IsAdmin=", true).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return nil, err
	}
	for _, u := range home {
		add(u)
	}
	rows, err := MembershipsByOrg(ctx, db, org)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return nil, err
	}
	for _, m := range rows {
		if m == nil || m.Workspace != "" || m.Project != "" || (m.Role != RoleAdmin && m.Role != RoleOwner) {
			continue
		}
		owner, name, ok := strings.Cut(m.User, "/")
		if !ok {
			continue
		}
		u, err := GetUserByName(ctx, db, owner, name)
		if err != nil {
			return nil, err
		}
		add(u)
	}
	return out, nil
}
