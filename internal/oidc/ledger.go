// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"time"

	"hanzo.ai/iam/pkg/schema"
)

// Ledger answers what IAM cannot read: whether the wallet an account spends from holds
// any money. The books are the host's — IAM links no ledger and cloud imports IAM — so
// the host that composes both binds the answer, as it binds the beta gate. It is a
// host-bound seam, never a request field.
type Ledger interface {
	// Holds reports whether the wallet of owner/name holds a balance of any kind: cash,
	// credit, or a debt.
	Holds(ctx context.Context, owner, name string) (bool, error)
}

var ledger Ledger

// BindLedger installs the ledger. The composition root binds it before it serves. A nil
// binding is the fail-closed default: with no books to ask, no account is known to hold
// nothing, so none is moved on a balance's account.
func BindLedger(l Ledger) { ledger = l }

// ledgerDeadline bounds one question to the books. Settle asks it on the sign-in path, so
// a ledger that hangs must cost the person a moment and no more.
const ledgerDeadline = 2 * time.Second

// holdsMoney reports whether user's wallet may hold a balance. It is true when the ledger
// says so and when it cannot say: no ledger bound, or one that does not answer in
// [ledgerDeadline].
func holdsMoney(ctx context.Context, user *schema.User) (bool, error) {
	if ledger == nil {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, ledgerDeadline)
	defer cancel()
	held, err := ledger.Holds(ctx, user.Owner, user.Name)
	if err != nil {
		return true, err
	}
	return held, nil
}
