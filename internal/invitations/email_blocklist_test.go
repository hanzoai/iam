// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package invitations

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"zap-proto.io/zip"

	"hanzo.ai/iam/pkg/schema"
)

func TestValidate_RejectsDisposableEmail(t *testing.T) {
	err := validate(&Input{
		Owner: "hanzo",
		Name:  "inv-disp",
		Email: "hanzo-recon-01@skidder.wtf",
		Quota: 1,
	}, nil)
	var he *zip.HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Fatalf("validate disposable invite email: err=%v, want 400", err)
	}
	if !strings.Contains(err.Error(), schema.ErrDisposableEmail.Error()) {
		t.Fatalf("validate disposable invite email: err=%q, want %q", err.Error(), schema.ErrDisposableEmail.Error())
	}

	if err := validate(&Input{
		Owner: "hanzo",
		Name:  "inv-ok",
		Email: "member@hanzo.ai",
		Quota: 1,
	}, nil); err != nil {
		t.Fatalf("validate legitimate invite email: %v", err)
	}
}
