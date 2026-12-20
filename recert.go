// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"hanzo.ai/iam/pkg/recert"
	"hanzo.ai/iam/pkg/store"
)

// recertCmd is `iam recert`: pkg/recert against the store it is pointed at, which must
// already exist, and which it names before it reads. It is run where the signing keys,
// the tenant key vault and the issuer settings of the serving process are; a host that
// embeds IAM runs recert.Run in its own binary with the store it serves.
//
// Reporting is the default, as for normalize, and exits non-zero while anything would
// move or cannot sign, so `iam recert` exiting zero is the check that the classical
// certs may go. --apply writes.
func recertCmd() *cobra.Command {
	var storeBackend, dbPath, sqlAddr string
	var apply, reverse bool
	cmd := &cobra.Command{
		Use:   "recert",
		Short: "Move applications from classical signing certs to their ML-DSA-65 twins",
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			switch storeBackend {
			case "", "sqlite":
				if _, err := os.Stat(dbPath); err != nil {
					return fmt.Errorf("recert: no store at %s: %w", dbPath, err)
				}
				fmt.Fprintf(out, "recert: store sqlite %s\n", dbPath)
			default:
				fmt.Fprintf(out, "recert: store %s %s\n", storeBackend, sqlAddr)
			}
			// Connect, not Open: recert changes applications and nothing else, so it does
			// not key users and memberships, and a report writes nothing.
			db, err := store.Connect(storeBackend, dbPath, sqlAddr)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			return recert.Run(cmd.Context(), db, out, apply, reverse)
		},
	}
	f := cmd.Flags()
	f.StringVar(&storeBackend, "store", "sqlite", "storage backend: sqlite | sql | datastore")
	f.StringVar(&dbPath, "db", "data/iam.db", "SQLite database path, which must exist (store=sqlite)")
	f.StringVar(&sqlAddr, "sql-addr", os.Getenv("IAM_SQL_ADDR"), "hanzoai/sql ZAP address for --store sql|datastore (default $IAM_SQL_ADDR)")
	f.BoolVar(&apply, "apply", false, "write the changes (default: report only, failing while any would move)")
	f.BoolVar(&reverse, "reverse", false, "move applications back from the twin to the classical cert")
	return cmd
}
