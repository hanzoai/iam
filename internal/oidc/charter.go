// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// PathCharter founds the org of one account that never reached it.
//
//	POST /v1/iam/charter   {"owner":"hanzo","name":"alice","dryRun":true}
//
// A founding application files every person it registers in an org of their own
// (Charter). An account the store failed to carry that far is left in the
// application's org — for `hanzo`, a customer in the org that holds staff — and
// Settle founds it the next time the person signs in. This is the same founding
// asked of an operator, for the ones who will not sign in again: one account per
// call, so the operator names who is a customer and who is staff, and no rule of
// ours guesses.
//
// `dryRun` answers what would happen and writes nothing. The founding it performs
// is Charter's own, so an org the person founded at the console is adopted, a
// half-founded one resumes, the grants, keys, passkeys and seats the account held
// move with it, and the account is its org's admin. Every such change is recorded
// by the converge (ActionOrgAdmin, Actor the account's key BEFORE the move, Org
// the org it moved to): the row is the way back.
//
// ONLY a SuperAdmin may, the predicate every platform gate asks (User.SuperAdmin).
// The attempt is recorded whether or not it succeeds.
const PathCharter = "/v1/iam/charter"

// charterBody names the account, and whether to only say what would be done.
type charterBody struct {
	Owner  string `json:"owner"`
	Name   string `json:"name"`
	DryRun bool   `json:"dryRun" url:"-"`

	Auth       string `json:"-" header:"Authorization"`
	Connecting string `json:"-" header:"CF-Connecting-IP"`
	Forwarded  string `json:"-" header:"X-Forwarded-For"`
}

// chartered is what was done, or with dryRun what would be: the account's key
// before, the org it works in after, and whether that org was already the
// person's own.
type chartered struct {
	From    string `json:"from"`
	Org     string `json:"org"`
	Adopted bool   `json:"adopted"`
	DryRun  bool   `json:"dryRun"`
}

// charterHandler founds the org of one account that never reached it: it moves the
// account into the org it owns already, or into one founded for it, and answers
// which. With dryRun it answers and writes nothing.
//
// The account keeps its identity — the same stored id, username and address — and
// brings its keys, passkeys, grants and seats in other orgs with it. Only a
// platform operator may, and the attempt is recorded whether or not it succeeds.
func charterHandler(db orm.DB) zip.TypedHandler[charterBody, httpx.Answer] {
	return func(ctx context.Context, in *charterBody) (*httpx.Answer, error) {
		bearer := httpx.BearerValue(in.Auth)
		if bearer == "" {
			return httpx.Bad(401, "present the access token of the operator", CodeLoginRequired), nil
		}
		// A token the person signed in with at one of the PLATFORM's applications, and
		// nobody's else: a tenant's application holding a SuperAdmin's token must not be
		// able to found orgs with it, nor may an impersonated or delegated one.
		claims, _, err := PlatformBearer(ctx, db, bearer)
		if IsUnanswered(err) {
			return Unavailable(), nil
		}
		if err != nil || claims.Imp {
			return httpx.Bad(401, "the access token is not valid", CodeLoginRequired), nil
		}
		operator, err := store.GetUserBySubject(ctx, db, claims.Subject)
		if err = Unanswered("operator", err); IsUnanswered(err) {
			return Unavailable(), nil
		}
		if err != nil {
			return httpx.Bad(500, "server_error", ""), nil
		}
		if operator == nil || operator.IsForbidden || operator.IsDeleted {
			return httpx.Bad(401, "the access token names no usable account", CodeLoginRequired), nil
		}
		actor := operator.Owner + "/" + operator.Name
		ip := httpx.Visitor(in.Connecting, in.Forwarded)
		object := clip(in.Owner, 128) + "/" + clip(in.Name, 128)
		if !operator.SuperAdmin() {
			audit(ctx, db, actor, "", object, ip, 403, in.DryRun)
			return httpx.Bad(403, "only a platform operator may found an organization for an account", ""), nil
		}
		// From here the caller is a SuperAdmin, and every answer is on the trail.
		refuse := func(status int, msg string) (*httpx.Answer, error) {
			audit(ctx, db, actor, "", object, ip, status, in.DryRun)
			return httpx.Bad(status, msg, ""), nil
		}
		if in.Owner == "" || in.Name == "" {
			return refuse(400, "name the account: owner and name")
		}
		// An account of a reserved org is a platform identity; provision, do not
		// promote.
		if policy.IsReservedOrg(in.Owner) {
			return refuse(400, "that account belongs to a platform organization")
		}
		target, err := store.GetUserByName(ctx, db, in.Owner, in.Name)
		if err != nil {
			return refuse(500, "server_error")
		}
		if target == nil || target.Owner != in.Owner {
			return refuse(404, "the account does not exist")
		}
		if target.Machine() {
			return refuse(400, "a machine is not given an organization")
		}
		if target.IsAdmin {
			return refuse(409, "the account administers its org already")
		}
		if held, err := seatedAbove(ctx, db, target); err != nil {
			return refuse(500, "server_error")
		} else if held {
			return refuse(409, "the account holds an owner or admin seat in its org; it is not a customer who landed there")
		}
		if n, err := store.KeysFiledIn(ctx, db, target.Owner, target.Name); err != nil {
			return refuse(500, "server_error")
		} else if n > 0 {
			return refuse(409, "the account holds API keys filed in "+target.Owner+"; re-file them before it moves")
		}

		out := chartered{From: object, DryRun: in.DryRun}
		if slug, err := adopted(ctx, db, target); err != nil {
			return refuse(500, "server_error")
		} else if slug != "" {
			out.Org, out.Adopted = slug, true
		} else if out.Org, err = derive(ctx, db, target); err != nil {
			return refuse(409, err.Error())
		}
		if in.DryRun {
			// Filed under no org: an audit row that names one holds its name
			// (store.OrgHeld), and a dry run must leave the slug it named free.
			audit(ctx, db, actor, "", object, ip, 200, true)
			return httpx.Good(out), nil
		}
		org, err := found(ctx, db, target) // never charter: that deletes the account when it fails
		if err != nil {
			return refuse(409, err.Error())
		}
		out.Org = org
		audit(ctx, db, actor, org, object, ip, 200, false)
		return httpx.Good(out), nil
	}
}

// audit records the operator's act: who asked, for whom, and what became of it. A
// dry run is on the trail too, named as one.
func audit(ctx context.Context, db orm.DB, actor, org, object, ip string, status int, dryRun bool) {
	owner, _ := splitSub(actor)
	if dryRun {
		object += " (dry run)"
	}
	store.Record(ctx, db, &schema.AuditLog{
		Owner:        owner,
		Organization: org,
		User:         actor,
		ClientIp:     ip,
		Action:       schema.ActionOrgAdmin,
		Object:       object,
		Method:       "POST",
		RequestUri:   PathCharter,
		StatusCode:   status,
	})
}
