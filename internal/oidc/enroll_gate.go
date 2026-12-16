// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Adding a factor is how an account changes hands, so a sign-in that must enroll one
// first proves a factor the account ALREADY holds, whichever factor that is and even
// when it is not one the organization accepts. Only an account holding nothing beyond
// what this sign-in already proved goes straight to enrollment.

var (
	errUnanswerable = errors.New("a second factor is required and none of yours can be used right now")
	errUnsent       = errors.New("a second factor is required and its code could not be sent")
	// ErrEnrollStale refuses an enrollment begun before the account's factors changed.
	ErrEnrollStale = errors.New("this account's second factors have changed; sign in again")
)

// heldFactors names every factor the account holds, passkeys included.
func heldFactors(ctx context.Context, db orm.DB, user *schema.User) ([]string, error) {
	list := factor.Held(user)
	n, err := factor.PasskeyCount(ctx, db, user)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		list = append(list, factor.WebAuthn)
	}
	return list, nil
}

// proofBeforeEnroll lists the held factors that must answer before enrollment, with
// any code sent. Empty means there is none to ask for. proven is the factor this
// sign-in already used, "" for a password, a provider or a wallet.
//
// A sign-in begun by a texted code always owes one: a phone number alone adds
// nothing, so an account holding nothing else answers at its confirmed address. One
// begun by an emailed code owes none, because that mailbox already recovers the
// account.
func proofBeforeEnroll(c *zip.Ctx, db orm.DB, user *schema.User, org *schema.Organization, proven string, now time.Time) ([]*schema.MfaProps, error) {
	list, err := heldFactors(c.Context(), db, user)
	if err != nil {
		return nil, err
	}
	owed, passkey := false, false
	for _, t := range list {
		owed = owed || t != proven
		passkey = passkey || t == factor.WebAuthn
	}
	var allow []*schema.MfaProps
	switch {
	case owed:
		allow = allowListFor(user, org, proven, false, passkey)
	case proven == factor.SMS:
		allow = emailAfterText(user, org)
	default:
		return nil, nil
	}
	if len(allow) == 0 {
		return nil, errUnanswerable
	}
	if allow = deliver(c, db, user, allow, now); len(allow) == 0 {
		return nil, errUnsent
	}
	return allow, nil
}

// emailAfterText is the second step of a sign-in that began with a texted code on an
// account with nothing else to ask for: the account's own confirmed address. A phone
// number alone neither signs anyone in nor lets them add a factor.
func emailAfterText(user *schema.User, org *schema.Organization) []*schema.MfaProps {
	if factor.Destination(user, factor.Email) == "" || !(user.EmailVerified || user.MfaEmailEnabled) || !otp.DeliveryConfigured() {
		return nil
	}
	p := &schema.MfaProps{MfaType: factor.Email, Enabled: true, IsPreferred: true}
	if org != nil {
		p.MfaRememberInHours = org.MfaRememberInHours
	}
	return []*schema.MfaProps{p}
}

// enrollAfterProof moves a ceremony that proved a held factor on to enrollment. It
// reports true when it answered the request: such a ceremony never opens a session
// itself, including when the account became compliant while it was held.
func enrollAfterProof(c *zip.Ctx, db orm.DB, user *schema.User, ch *schema.LoginChallenge, payload enrollPayload, now time.Time) (bool, error) {
	if !ch.Enroll {
		return false, nil
	}
	ctx := c.Context()
	org, err := store.GetOrganizationByName(ctx, db, user.Owner)
	if err != nil {
		return true, httpx.Err(c, "internal error")
	}
	missing, err := factor.RequiredFactors(ctx, db, org, user)
	if err != nil {
		return true, httpx.Err(c, "internal error")
	}
	if len(missing) == 0 {
		return true, httpx.ErrCode(c, ErrEnrollStale.Error(), CodeLoginRequired)
	}
	return true, mintEnrollResponse(c, db, user, missing, payload, now)
}

// recoveryOnly reports whether a sign-in none of the account's factors can answer may
// still be held for a recovery code.
func recoveryOnly(user *schema.User, err error) bool {
	return len(user.RecoveryCodes) > 0 && (errors.Is(err, errUnanswerable) || errors.Is(err, errUnsent))
}

// EnrollCurrent reports whether the account still holds exactly the factors it held
// when ch was issued. Call it with the account locked: an enrollment left open cannot
// replace or sit beside a factor its owner has since set up.
func EnrollCurrent(ctx context.Context, db orm.DB, ch *schema.LoginChallenge, user *schema.User) error {
	fresh, err := orm.Get[schema.LoginChallenge](db, challengeOwner+"/"+ch.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return ErrChallenge
	}
	if err != nil {
		return err
	}
	if fresh.Used || fresh.Kind != KindEnroll || nowFunc().Unix() > fresh.ExpireIn {
		return ErrChallenge
	}
	var p enrollPayload
	if err := json.Unmarshal([]byte(fresh.Payload), &p); err != nil {
		return ErrChallenge
	}
	now, err := heldFactors(ctx, db, user)
	if err != nil {
		return err
	}
	then := make(map[string]bool, len(p.Held))
	for _, t := range p.Held {
		then[t] = true
	}
	if len(then) != len(now) {
		return ErrEnrollStale
	}
	for _, t := range now {
		if !then[t] {
			return ErrEnrollStale
		}
	}
	return nil
}
