// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"hanzo.ai/iam/pkg/store"
)

// pruneCmd is the operator's pass over the rows no write reaches (store.Prune).
// With no directory it counts and writes nothing.
func pruneCmd() *cobra.Command {
	var storeBackend, dbPath, sqlAddr string
	cmd := &cobra.Command{
		Use:   "prune [directory]",
		Short: "Count dead and old rows; with a directory, copy them there and remove them",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Connect, not Open: counting must not write to the store.
			db, err := store.Connect(storeBackend, dbPath, sqlAddr)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			var dir string
			if len(args) == 1 {
				dir = args[0]
			}
			report, err := store.Prune(cmd.Context(), db, dir, time.Now())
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
	f.StringVar(&storeBackend, "store", "sqlite", "storage backend: sqlite | sql | datastore")
	f.StringVar(&dbPath, "db", "data/iam.db", "SQLite database path (store=sqlite)")
	f.StringVar(&sqlAddr, "sql-addr", os.Getenv("SQL_ADDR"), "hanzoai/sql ZAP address for --store sql|datastore (default $SQL_ADDR)")
	return cmd
}
