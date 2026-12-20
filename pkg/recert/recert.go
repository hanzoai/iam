// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package recert moves the applications of an identity store from classical signing
// certs to their ML-DSA-65 twins, and says which cannot sign ML-DSA-65.
//
// It is a library so that whichever process serves the store runs it with the store
// that process serves: the standalone `iam recert`, and the serving binary of a host
// that embeds IAM, which holds the same signing keys, tenant vault and master key.
package recert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Run moves every application's signing cert from a platform cert that is not
// ML-DSA-65 (JOSE) to its ML-DSA-65 twin: `cert-hanzo` and `cert-hanzo-mldsa65` to
// `cert-hanzo-pq`.
//
// An application names the cert it signs with, and nothing re-reads that name once
// the row exists: the seed creates missing rows and reconciles only the fields that
// are policy (enableSignUp, providers, ...), the provision document upserts the
// applications it declares, and a client registered at runtime is stored with the
// default of its day. So the applications declared in init_data.json, the ones
// registered since, and the ones an organization made for itself all keep the cert
// they were born with, and the day the classical certs are deleted each of them
// answers 500 at the token endpoint. This is the one place that name changes.
//
// The twin of a cert is its name with a trailing `-mldsa65` removed and `-pq` added,
// and the move happens only when that twin is a platform cert of this issuer that
// signs ML-DSA-65 with a key this process holds and that its row publishes: run it
// where the signing keys, the tenant key vault and the issuer settings are, in the
// process that serves the store, and a twin that cannot sign is refused rather than
// moved onto. An application naming its own organization's tenant cert is not moved:
// that cert is the organization's, not the platform's, and a platform twin that an
// organization's tenant cert has taken the name of is refused for the same reason.
//
// Every application is asked what the token endpoint will ask the day the classical
// certs are deleted: can it sign ML-DSA-65? The run fails, and names each, while any
// cannot: one with no cert, on an unknown one, on a classical one with no twin, on an
// organization's cert that is not ML-DSA-65 or whose key the vault does not give.
// Applications are read a page at a time in key order, so none is missed however many
// there are. A store that holds no admin organization or no application is not an
// identity store and is refused: a pass over nothing would read as a pass.
//
// A run that only reports fails too while any application would move, so a run that
// exits zero is a store with nothing left to move and nothing that cannot sign.
// apply writes, one row at a time, so it can be stopped and resumed; a second run
// reports zero. reverse moves applications back from a twin to the cert it replaced
// (the classical name), for rolling the step back while that cert still exists.
func Run(ctx context.Context, db orm.DB, out io.Writer, apply, reverse bool) error {
	org, err := store.GetOrganizationByName(ctx, db, policy.AdminOrg)
	if err != nil {
		return fmt.Errorf("recert: read the admin organization: %w", err)
	}
	if org == nil {
		return errors.New("recert: the store holds no admin organization, so it is not the identity store: check the backend and its address")
	}
	moves, err := recertMoves(ctx, db, reverse)
	if err != nil {
		return err
	}
	// An organization's own tenant cert is never a platform cert of the same name.
	tenant := map[string]bool{}
	if err := walk(ctx, db, func(c *schema.Cert) error {
		if c.Tenant() {
			tenant[c.Owner+"/"+c.Name] = true
		}
		return nil
	}); err != nil {
		return fmt.Errorf("read certs: %w", err)
	}

	counts := map[string]int{}
	var seen, changed, stranded, failed, idle int
	err = walk(ctx, db, func(a *schema.Application) error {
		seen++
		id := a.Owner + "/" + a.Name
		to, move := moves[a.Cert]
		if tenant[a.Owner+"/"+a.Cert] {
			move = false
		}
		if move && tenant[a.Owner+"/"+to] {
			fmt.Fprintf(out, "  %s  cert %s -> %s refused: %s is the organization's own cert\n", id, a.Cert, to, to)
			stranded++
			return nil
		}
		if !move {
			// Where it stays it must sign ML-DSA-65 all the same.
			if !reverse {
				if err := oidc.SignsPQ(ctx, db, a); err != nil {
					if namesNothing(ctx, db, a) {
						fmt.Fprintf(out, "  %s  cert %q names no cert, and signs nothing today either: %v\n", id, a.Cert, err)
						idle++
						return nil
					}
					fmt.Fprintf(out, "  %s  cert %s: %v\n", id, a.Cert, err)
					stranded++
				}
			}
			return nil
		}
		if !reverse {
			planned := *a
			planned.Cert = to
			if err := oidc.SignsPQ(ctx, db, &planned); err != nil {
				fmt.Fprintf(out, "  %s  cert %s -> %s refused: %v\n", id, a.Cert, to, err)
				stranded++
				return nil
			}
		}
		fmt.Fprintf(out, "  %s  cert %s -> %s\n", id, a.Cert, to)
		counts[a.Cert+" -> "+to]++
		changed++
		if !apply {
			return nil
		}
		// The page's copy was read raw; the write goes through the stored row.
		row, err := store.GetApplicationByName(ctx, db, a.Owner, a.Name)
		if err == nil && row != nil {
			row.Cert = to
			err = row.UpdateCtx(ctx)
		}
		if err != nil {
			fmt.Fprintf(out, "  %s  update failed: %v\n", id, err)
			changed--
			counts[a.Cert+" -> "+to]--
			failed++
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read applications: %w", err)
	}
	if seen == 0 {
		return errors.New("recert: the store holds no applications, so it is not the identity store: check the backend and its address")
	}

	pairs := make([]string, 0, len(counts))
	for p, n := range counts {
		if n > 0 {
			pairs = append(pairs, p)
		}
	}
	sort.Strings(pairs)
	for _, p := range pairs {
		fmt.Fprintf(out, "recert: %5d  %s\n", counts[p], p)
	}
	verb := "would move"
	if apply {
		verb = "moved"
	}
	fmt.Fprintf(out, "recert: %s %d of %d applications\n", verb, changed, seen)
	if idle > 0 {
		fmt.Fprintf(out, "recert: %d organization applications name no cert and answer 500 today; the cutover takes nothing from them\n", idle)
	}
	if apply && changed > 0 {
		fmt.Fprintln(out, "recert: a serving pod reads an application from its cache for up to two minutes")
	}
	// An application that cannot sign ML-DSA-65 answers 500 at the token endpoint the
	// day the classical certs are deleted, so a run that leaves one is a failed run, and
	// the exit says so. So is a write that did not land, and so is a report with moves
	// still to make: only a store with nothing left to do passes.
	if stranded > 0 || failed > 0 {
		return fmt.Errorf("recert: %d applications cannot sign ML-DSA-65, %d updates failed", stranded, failed)
	}
	if !apply && changed > 0 && !reverse {
		return fmt.Errorf("recert: %d applications would move; re-run with --apply to write", changed)
	}
	return nil
}

// namesNothing reports whether an organization's application names no cert that exists
// (none, or a name no row answers to), so it cannot sign today and the cutover takes
// nothing from it. A platform application never counts: one that names nothing stops a pod
// from starting. A read that fails counts as a cert that exists.
func namesNothing(ctx context.Context, db orm.DB, a *schema.Application) bool {
	if policy.IsSigningOwner(a.Owner) {
		return false
	}
	if a.Cert == "" {
		return true
	}
	if c, err := store.GetSigningCert(ctx, db, a.Cert); err != nil || c != nil {
		return false
	}
	c, err := store.GetCert(ctx, db, a.Owner, a.Cert)
	return err == nil && c == nil
}

// recertPage is how many rows one read walks.
const recertPage = 500

// walk reads every row of a kind, a page at a time in key order, so a write made
// between pages cannot shift a row out of the walk and no row is left unread past a
// page limit of the store.
func walk[T any](ctx context.Context, db orm.DB, each func(*T) error) error {
	kind := orm.Kind[T]()
	for last := ""; ; {
		q, err := orm.After(db.Query(kind), last)
		if err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		var rows []*T
		keys, err := q.Limit(recertPage).GetAll(ctx, &rows)
		if err != nil && !errors.Is(err, orm.ErrNotFound) {
			return fmt.Errorf("%s after %q: %w", kind, last, err)
		}
		for i, key := range keys {
			last = key.Encode()
			if i >= len(rows) || rows[i] == nil {
				continue
			}
			if err := orm.DeserializeFields(rows[i]); err != nil {
				return fmt.Errorf("%s %s: %w", kind, key.Encode(), err)
			}
			if err := each(rows[i]); err != nil {
				return err
			}
		}
		if len(keys) < recertPage {
			return nil
		}
	}
}

// recertMoves maps each platform cert name to the name its applications move to.
// Forward: every cert that is not ML-DSA-65 (JOSE) whose twin is a platform
// ML-DSA-65 cert. Reverse: each twin back to the classical cert it replaced, taken
// to be the one that is not the first spelling's.
func recertMoves(ctx context.Context, db orm.DB, reverse bool) (map[string]string, error) {
	platform := map[string]*schema.Cert{}
	for _, owner := range policy.SigningOwners() {
		rows, err := orm.TypedQuery[schema.Cert](db).Filter("Owner=", owner).GetAll(ctx)
		if err != nil {
			return nil, fmt.Errorf("read certs of %s: %w", owner, err)
		}
		for _, c := range rows {
			if c != nil && !c.Tenant() && !c.Delegates() && platform[c.Name] == nil {
				platform[c.Name] = c
			}
		}
	}
	moves := map[string]string{}
	for name, c := range platform {
		if c.JOSE() {
			continue
		}
		twin := platform[oidc.Twin(name)]
		if twin == nil || !twin.JOSE() {
			continue
		}
		if reverse {
			if !strings.HasSuffix(name, "-mldsa65") {
				moves[twin.Name] = name
			}
			continue
		}
		moves[name] = twin.Name
	}
	return moves, nil
}
