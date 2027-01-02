// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"fmt"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the "pgx" driver --store sql opens
	"github.com/spf13/cobra"

	"hanzo.ai/iam/pkg/store"
)

// pruneCmd is the operator's pass over the rows no write reaches (store.Prune).
// With no directory it counts and changes nothing.
func pruneCmd() *cobra.Command {
	var storeBackend, dbPath, sqlAddr string
	cmd := &cobra.Command{
		Use:   "prune [directory]",
		Short: "Count dead and old rows; with a directory, copy them there and remove them",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, conn, err := store.OpenPrune(cmd.Context(), storeBackend, dbPath, sqlAddr)
			if err != nil {
				return err
			}
			defer func() {
				_ = db.Close()
				if conn != nil {
					_ = conn.Close()
				}
			}()
			var dir string
			if len(args) == 1 {
				dir = args[0]
			}
			report, err := store.Prune(cmd.Context(), db, conn, dir, time.Now())
			out := cmd.OutOrStdout()
			for _, r := range report {
				fmt.Fprintf(out, "%s rows=%d dead=%d removed=%d", r.Kind, r.Rows, r.Dead, r.Removed)
				if r.SHA256 != "" {
					fmt.Fprintf(out, " file=%s records=%d sha256=%s", r.File, r.Lines, r.SHA256)
				}
				fmt.Fprintln(out)
			}
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&storeBackend, "store", "sqlite", "storage backend: sqlite | sql")
	f.StringVar(&dbPath, "db", "data/iam.db", "SQLite database path (store=sqlite)")
	f.StringVar(&sqlAddr, "sql-addr", os.Getenv("SQL_ADDR"), "postgres:// address for --store sql (default $SQL_ADDR)")
	return cmd
}
