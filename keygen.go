// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	policy "hanzo.ai/authz"
)

// keygenCmd makes an ML-DSA-65 signing key for a Cert: the private AKP JWK goes to a
// file created exclusively with mode 0400 (the file the deployment mounts under
// $IAM_SIGNING_KEYS, named for the Cert; in production it is stored in KMS and
// delivered from there), and the public AKP JWK, which is the Cert row's
// `certificate`, and its fingerprint are printed. The private key is never printed.
func keygenCmd() *cobra.Command {
	var out, kid string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an ML-DSA-65 signing key (private JWK to --out, public JWK to stdout)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return errors.New("--out is required")
			}
			if kid == "" {
				kid = filepath.Base(out)
			}
			sk, err := policy.GenerateKey()
			if err != nil {
				return err
			}
			private, err := json.Marshal(policy.PrivateJWK(kid, sk))
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
			if err != nil {
				return err
			}
			if _, err := f.Write(private); err != nil {
				_ = f.Close()
				_ = os.Remove(out)
				return err
			}
			if err := f.Close(); err != nil {
				_ = os.Remove(out)
				return err
			}
			public, err := json.Marshal(policy.PublicJWK(kid, sk.PublicKey()))
			if err != nil {
				return err
			}
			sum := sha256.Sum256(sk.PublicKey().Bytes())
			fmt.Fprintf(cmd.OutOrStdout(), "kid         %s\nfingerprint sha256:%s\ncertificate %s\n", kid, hex.EncodeToString(sum[:]), public)
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "file to create for the private JWK (refuses to overwrite)")
	cmd.Flags().StringVar(&kid, "kid", "", "key id the JWKS publishes it under (default: the file name, which is the Cert name)")
	return cmd
}
