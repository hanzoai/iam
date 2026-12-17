// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// Unconfirmed reports whether u is an account that signs in with a wallet and holds
// no address a code proved: a person (never a machine or a platform identity) with at
// least one wallet whose address is absent or unproven. Every account holds an
// address a code proved, so such an account is usable only once it confirms one, and
// the wallet that signs it in is the credential that does it.
//
// It does not look at a password or an address that was merely written: a person who
// can edit their own row could lift the rule by setting either, and neither proves
// anything. Only a proof does, which is what User.Confirmed says.
//
// One predicate, asked wherever a credential becomes access: the one mint path, the
// refresh grant, a federated sign-in, a device approval and an API key.
func Unconfirmed(ctx context.Context, db orm.DB, u *schema.User) (bool, error) {
	if u == nil || u.Machine() || u.SuperAdmin() || policy.IsReservedOrg(u.Owner) ||
		(u.Email != "" && u.EmailVerified) {
		return false, nil
	}
	wallets, err := WalletsOf(ctx, db, u.Owner, u.Name)
	return len(wallets) > 0, err
}
