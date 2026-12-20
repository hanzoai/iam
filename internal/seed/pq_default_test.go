// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package seed

import (
	"context"
	"testing"

	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

func TestApply_CertWithEmptyCryptoAlgorithmDefaultsToMLDSA65(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()

	_, err := Apply(ctx, db, &initData{
		Certs: []*schema.Cert{
			{Owner: "admin", Name: "cert-pq-default"},
			{Owner: "admin", Name: "cert-tls-ssl", Type: "SSL"},
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	pq, err := orm.Get[schema.Cert](db, "admin/cert-pq-default")
	if err != nil || pq == nil {
		t.Fatalf("load cert-pq-default: %v", err)
	}
	if pq.CryptoAlgorithm != schema.AlgMLDSA65 {
		t.Fatalf("seeded default cert CryptoAlgorithm = %q, want %q", pq.CryptoAlgorithm, schema.AlgMLDSA65)
	}

	ssl, err := orm.Get[schema.Cert](db, "admin/cert-tls-ssl")
	if err != nil || ssl == nil {
		t.Fatalf("load cert-tls-ssl: %v", err)
	}
	if ssl.CryptoAlgorithm != "" {
		t.Fatalf("SSL cert CryptoAlgorithm = %q, want empty (not forced to MLDSA65)", ssl.CryptoAlgorithm)
	}
}
