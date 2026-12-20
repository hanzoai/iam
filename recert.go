// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// recertCmd moves every application's signing cert from a platform cert that is not
// ML-DSA-65 to its ML-DSA-65 twin: `cert-hanzo` and `cert-hanzo-mldsa65` to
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
// signs ML-DSA-65. An application naming its own organization's tenant cert is not
// touched: that cert is the organization's, not the platform's.
//
// Reporting is the default, as for normalize. --apply writes, one row at a time, so
// it can be stopped and resumed; a second run reports zero. --reverse moves
// applications back from a twin to the cert it replaced (the classical name), for
// rolling the step back while that cert still exists.
func recertCmd() *cobra.Command {
	var storeBackend, dbPath, sqlAddr string
	var apply, reverse bool
	cmd := &cobra.Command{
		Use:   "recert",
		Short: "Move applications from classical signing certs to their ML-DSA-65 twins",
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := openStore(storeBackend, dbPath, sqlAddr)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			return recertApplications(cmd.Context(), cmd, db, apply, reverse)
		},
	}
	f := cmd.Flags()
	f.StringVar(&storeBackend, "store", "sqlite", "storage backend: sqlite | sql | datastore")
	f.StringVar(&dbPath, "db", "data/iam.db", "SQLite database path (store=sqlite)")
	f.StringVar(&sqlAddr, "sql-addr", os.Getenv("IAM_SQL_ADDR"), "hanzoai/sql ZAP address for --store sql|datastore (default $IAM_SQL_ADDR)")
	f.BoolVar(&apply, "apply", false, "write the changes (default: report only)")
	f.BoolVar(&reverse, "reverse", false, "move applications back from the twin to the classical cert")
	return cmd
}

// isPQ reports whether a cert signs ML-DSA-65.
func isPQ(c *schema.Cert) bool { return c != nil && c.CryptoAlgorithm == schema.AlgMLDSA65 }

// twinOf is the ML-DSA-65 cert name that replaces a platform cert.
func twinOf(name string) string { return strings.TrimSuffix(name, "-mldsa65") + "-pq" }

// recertMoves maps each platform cert name to the name its applications move to.
// Forward: every cert that is not ML-DSA-65 whose twin is a platform
// ML-DSA-65 cert. Reverse: each twin back to the classical cert it replaced, taken
// to be the one that is not the first spelling's.
//
// The second result is every platform cert that is not ML-DSA-65, which the report
// uses to name the applications that have nowhere to move.
func recertMoves(ctx context.Context, db orm.DB, reverse bool) (moves map[string]string, classical map[string]bool, err error) {
	platform := map[string]*schema.Cert{}
	for _, owner := range policy.SigningOwners() {
		rows, err := orm.TypedQuery[schema.Cert](db).Filter("Owner=", owner).GetAll(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("read certs of %s: %w", owner, err)
		}
		for _, c := range rows {
			if c != nil && !c.Tenant() && !c.Delegates() && platform[c.Name] == nil {
				platform[c.Name] = c
			}
		}
	}
	moves = map[string]string{}
	classical = map[string]bool{}
	for name, c := range platform {
		if isPQ(c) {
			continue
		}
		classical[name] = true
		twin := platform[twinOf(name)]
		if twin == nil || !isPQ(twin) {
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
	return moves, classical, nil
}

func recertApplications(ctx context.Context, cmd *cobra.Command, db orm.DB, apply, reverse bool) error {
	moves, classical, err := recertMoves(ctx, db, reverse)
	if err != nil {
		return err
	}
	apps, err := orm.TypedQuery[schema.Application](db).GetAll(ctx)
	if err != nil {
		return fmt.Errorf("read applications: %w", err)
	}
	// An organization's own tenant cert is never a platform cert of the same name.
	tenant := map[string]bool{}
	certs, err := orm.TypedQuery[schema.Cert](db).GetAll(ctx)
	if err != nil {
		return fmt.Errorf("read certs: %w", err)
	}
	for _, c := range certs {
		if c != nil && c.Tenant() {
			tenant[c.Owner+"/"+c.Name] = true
		}
	}

	out := cmd.OutOrStdout()
	counts := map[string]int{}
	changed, stranded := 0, 0
	for _, a := range apps {
		if a == nil || tenant[a.Owner+"/"+a.Cert] {
			continue
		}
		to, ok := moves[a.Cert]
		if !ok {
			if !reverse && classical[a.Cert] {
				stranded++
				fmt.Fprintf(out, "  %s/%s  cert %s has no ML-DSA-65 twin\n", a.Owner, a.Name, a.Cert)
			}
			continue
		}
		fmt.Fprintf(out, "  %s/%s  cert %s -> %s\n", a.Owner, a.Name, a.Cert, to)
		counts[a.Cert+" -> "+to]++
		changed++
		if !apply {
			continue
		}
		a.Cert = to
		if err := a.UpdateCtx(ctx); err != nil {
			return fmt.Errorf("update %s/%s: %w", a.Owner, a.Name, err)
		}
	}

	pairs := make([]string, 0, len(counts))
	for p := range counts {
		pairs = append(pairs, p)
	}
	sort.Strings(pairs)
	for _, p := range pairs {
		fmt.Fprintf(out, "recert: %5d  %s\n", counts[p], p)
	}
	verb := "would move"
	if apply {
		verb = "moved"
	}
	fmt.Fprintf(out, "recert: %s %d of %d applications\n", verb, changed, len(apps))
	if !apply && changed > 0 {
		fmt.Fprintln(out, "recert: re-run with --apply to write")
	}
	// An application left on a classical cert answers 500 at the token endpoint the day
	// that cert is deleted, so a run that leaves one is a failed run, and the exit says so.
	if stranded > 0 {
		return fmt.Errorf("recert: %d applications sign with a classical cert that has no ML-DSA-65 twin", stranded)
	}
	return nil
}
