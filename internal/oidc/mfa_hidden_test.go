// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"slices"
	"testing"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
)

type hiddenSender struct{}

func (hiddenSender) Send(context.Context, otp.Message) error { return nil }

func TestHiddenFactorIsOfferedOnlyWhenItIsTheLast(t *testing.T) {
	t.Setenv(factor.EnvRequire2FAOrgs, "hanzo")
	otp.BindSender(hiddenSender{})
	t.Cleanup(func() { otp.BindSender(nil) })
	hide := &schema.Organization{MfaItems: []*schema.MfaItem{{Name: "sms", Rule: "Hidden"}}}
	both := &schema.User{Owner: "hanzo", Name: "a", Phone: "+14155550134", MfaPhoneEnabled: true, TotpSecret: "S", PreferredMfaType: factor.App}
	only := &schema.User{Owner: "hanzo", Name: "b", Phone: "+14155550135", MfaPhoneEnabled: true, PreferredMfaType: factor.SMS}
	for _, c := range []struct {
		name    string
		user    *schema.User
		org     *schema.Organization
		passkey bool
		want    []string
	}{
		{"no rule", both, &schema.Organization{}, false, []string{"app", "sms"}},
		{"hidden beside an app", both, hide, false, []string{"app"}},
		{"hidden beside a passkey", only, hide, true, []string{"webauthn"}},
		{"hidden but the last one", only, hide, false, []string{"sms"}},
	} {
		if got := offeredTypes(allowListFor(c.user, c.org, "", true, c.passkey)); !slices.Equal(got, c.want) {
			t.Errorf("%s: offered %v, want %v", c.name, got, c.want)
		}
	}
	missing, err := factor.RequiredFactors(context.Background(), nil, hide, &schema.User{Owner: "hanzo", Name: "c", Phone: "+14155550136"})
	if err != nil || slices.Contains(missing, factor.SMS) || !slices.Contains(missing, factor.App) {
		t.Errorf("enrollment asked for %v (%v), want the app and not texts", missing, err)
	}
}
