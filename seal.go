// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/spf13/cobra"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/seal"
	"hanzo.ai/iam/internal/users"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// sealCmd converts the credentials still in an earlier form: bare, or sealed
// under a key that is no longer the first. A sign-in converts the account that
// signs in; this converts the rest, and is what makes an old key droppable.
//
// It reports by default and writes with --apply. It is safe to stop and run
// again: each row is written on its own, only where it still holds what was read,
// and a converted row is skipped.
func sealCmd() *cobra.Command {
	var storeBackend, dbPath, sqlAddr string
	var apply bool
	cmd := &cobra.Command{
		Use:   "seal",
		Short: "Seal stored credentials under the current key (needs $IAM_SIGNING_KEYS/seal)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Open, not Serve: a batch job reads the whole table.
			db, err := store.Open(storeBackend, dbPath, sqlAddr)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			return sealCredentials(cmd.Context(), cmd, db, apply)
		},
	}
	f := cmd.Flags()
	f.StringVar(&storeBackend, "store", "sqlite", "storage backend: sqlite | sql | datastore")
	f.StringVar(&dbPath, "db", "data/iam.db", "SQLite database path (store=sqlite)")
	f.StringVar(&sqlAddr, "sql-addr", os.Getenv("IAM_SQL_ADDR"), "hanzoai/sql ZAP address for --store sql|datastore (default $IAM_SQL_ADDR)")
	f.BoolVar(&apply, "apply", false, "write the changes (default: report only)")
	return cmd
}

// sealCredentials reports, and with apply performs, the conversion. It then
// prints how many values each key id holds.
func sealCredentials(ctx context.Context, cmd *cobra.Command, db orm.DB, apply bool) error {
	if err := seal.Ready(); err != nil {
		return err
	}
	// A key that does not open this database must not seal its rows.
	if apply {
		if err := seal.Rotate(ctx, db); err != nil {
			return err
		}
	}
	rows, err := orm.TypedQuery[schema.User](db).GetAll(ctx)
	if err != nil {
		return fmt.Errorf("read users: %w", err)
	}

	out := cmd.OutOrStdout()
	values := map[string]int{}
	var pending, converted, failed, left, codes int
	for _, u := range rows {
		if earlierForm(u) {
			pending++
			if apply {
				written, err := users.Convert(ctx, db, u, "", "")
				if written {
					converted++
				}
				if err != nil {
					failed++
					fmt.Fprintf(out, "  %s/%s  %v\n", u.Owner, u.Name, err)
				}
				if earlierForm(u) {
					left++
				}
			}
		}
		for _, v := range []string{u.PasswordHash, u.TotpSecret} {
			if v != "" {
				values[seal.ID(v)]++
			}
		}
		if slices.ContainsFunc(u.RecoveryCodes, factor.Bare) {
			codes++
		}
	}

	for _, id := range slices.Sorted(maps.Keys(values)) {
		held := "key " + id
		if id == "" {
			held = "not sealed"
		}
		fmt.Fprintf(out, "seal: %s: %d values\n", held, values[id])
	}
	fmt.Fprintf(out, "seal: %d rows hold a recovery code in the clear\n", codes)
	if !apply {
		fmt.Fprintf(out, "seal: would convert %d of %d rows\n", pending, len(rows))
		if pending > 0 {
			fmt.Fprintln(out, "seal: re-run with --apply to write")
		}
		return nil
	}
	fmt.Fprintf(out, "seal: converted %d of %d rows; %d failed; %d still to convert\n", converted, len(rows), failed, left)
	if left > 0 {
		return fmt.Errorf("seal: %d rows are still in an earlier form", left)
	}
	return nil
}

// earlierForm reports whether u holds a credential this command would rewrite.
func earlierForm(u *schema.User) bool {
	old := func(v string) bool { return v != "" && !seal.Current(v) }
	return old(u.PasswordHash) || old(u.TotpSecret) || slices.ContainsFunc(u.RecoveryCodes, factor.Bare)
}
