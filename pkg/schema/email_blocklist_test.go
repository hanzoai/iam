// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"errors"
	"testing"
)

func TestValidateEmail_BlockedExact(t *testing.T) {
	blocked := []string{
		"hanzo-recon-01@skidder.wtf",
		"abuse@tempmail.ai",
		"abuse@emailnox.live",
		"bulk001@euploading.com",
		"bulk001@opick.my.id",
		"bulk001@gacormail.me",
		"bulk001@8m30mail.com",
		"test@mailinator.com",
		"x@anonaddy.me",
		"x@anonaddy.com",
		"x@addy.io",
		"x@duck.com",
		"x@simplelogin.co",
		"x@simplelogin.com",
		"x@simplelogin.fr",
		"x@simplelogin.io",
		"x@slmail.me",
		"x@passmail.net",
		"x@mozmail.com",
		"x@relay.firefox.com",
		"x@guerrillamail.com",
		"x@sharklasers.com",
		"x@10minutemail.com",
		"x@tempmail.com",
		"x@temp-mail.org",
		"x@yopmail.com",
		"x@trashmail.com",
		"x@maildrop.cc",
		"x@mail.tm",
		"x@getnada.com",
		"x@cock.li",
		"x@burnermail.io",
		"x@cloaked.id",
		"x@33mail.com",
		"x@hide.me",
	}
	for _, addr := range blocked {
		err := ValidateEmail(addr)
		if !errors.Is(err, ErrDisposableEmail) {
			t.Errorf("ValidateEmail(%q) = %v, want ErrDisposableEmail", addr, err)
		}
		if !IsDisposableEmail(addr) {
			t.Errorf("IsDisposableEmail(%q) = false, want true", addr)
		}
	}
}

func TestValidateEmail_BlockedSubdomains(t *testing.T) {
	cases := []string{
		"foo@a.b.skidder.wtf",
		"foo@sub.skidder.wtf",
		"foo@user.anonaddy.com",
		"foo@a.b.mailinator.com",
		"foo@x.yopmail.com",
		"foo@alias.simplelogin.co",
		"foo@deep.nested.duck.com",
	}
	for _, addr := range cases {
		err := ValidateEmail(addr)
		if !errors.Is(err, ErrDisposableEmail) {
			t.Errorf("ValidateEmail(%q) = %v, want ErrDisposableEmail", addr, err)
		}
	}
}

func TestValidateEmail_NormalizationCaseAndTrailingDot(t *testing.T) {
	cases := []string{
		"USER@SKIDDER.WTF.",
		"  User@Skidder.WTF  ",
		"FOO@A.B.SKIDDER.WTF.",
		"Test@Mailinator.COM.",
		"X@DUCK.COM.",
	}
	for _, addr := range cases {
		err := ValidateEmail(addr)
		if !errors.Is(err, ErrDisposableEmail) {
			t.Errorf("ValidateEmail(%q) = %v, want ErrDisposableEmail", addr, err)
		}
	}
	if !IsBlockedEmailDomain("SKIDDER.WTF.") {
		t.Error("IsBlockedEmailDomain(\"SKIDDER.WTF.\") = false, want true")
	}
}

func TestValidateEmail_MalformedIPLiteralAndNonFQDN(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"notanemail",
		"@gmail.com",
		"user@",
		"a@b@gmail.com",
		"a@[1.2.3.4]",
		"a@[::1]",
		"a@1.2.3.4",
		"a@localhost",
		"a@intranet",
		"a@.gmail.com",
		"a@gmail..com",
		"a@gmail.com..",
		"a@gmail.com.",
		"a@-gmail.com",
		"a@gmail-.com",
		"a@example.1",
		"a@example.123",
		".a@gmail.com",
		"a.@gmail.com",
		"a..b@gmail.com",
		"Alice <alice@gmail.com>",
		"alice@gmail.com\r\nBcc: victim@hanzo.ai",
	}
	for _, addr := range invalid {
		err := ValidateEmail(addr)
		if !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("ValidateEmail(%q) = %v, want ErrInvalidEmail", addr, err)
		}
	}
}

func TestValidateEmail_NoFalsePositivePartialSuffix(t *testing.T) {
	allowed := []string{
		"a@notskidder.wtf",
		"a@myduck.com",
		"a@goodmailinator.com",
		"a@notyopmail.com",
		"a@mysimplelogin.com",
		"a@superanonaddy.com",
	}
	for _, addr := range allowed {
		if err := ValidateEmail(addr); err != nil {
			t.Errorf("ValidateEmail(%q) = %v, want nil (no false-positive partial suffix match)", addr, err)
		}
	}
}

func TestValidateEmail_LegitimateProvidersAllowed(t *testing.T) {
	allowed := []string{
		"a@gmail.com",
		"alice+hanzo@gmail.com",
		"Alice.Smith@Gmail.com",
		"a@hanzo.ai",
		"a@lux.network",
		"a@zoo.ngo",
		"a@outlook.com",
		"a@icloud.com",
		"a@proton.me",
		"a@protonmail.com",
		"a@fastmail.com",
		"a@hey.com",
		"a@privaterelay.appleid.com",
		"user@sub.corp.example.com",
		"user@xn--nxasmq6b.xn--jxalpdlp",
	}
	for _, addr := range allowed {
		if err := ValidateEmail(addr); err != nil {
			t.Errorf("ValidateEmail(%q) = %v, want nil", addr, err)
		}
		if IsDisposableEmail(addr) {
			t.Errorf("IsDisposableEmail(%q) = true, want false", addr)
		}
	}
}

func TestValidateEmail_EnvOverrides(t *testing.T) {
	t.Run("IAM_BLOCKED_EMAIL_DOMAINS adds runtime domains", func(t *testing.T) {
		if err := ValidateEmail("a@newburner.example"); err != nil {
			t.Fatalf("baseline: %v", err)
		}
		t.Setenv(EnvBlockedEmailDomains, " newburner.example , @TEMP-ABUSE.XYZ. ")
		for _, addr := range []string{
			"a@newburner.example",
			"a@sub.newburner.example",
			"a@temp-abuse.xyz",
			"a@deep.temp-abuse.xyz",
		} {
			if err := ValidateEmail(addr); !errors.Is(err, ErrDisposableEmail) {
				t.Errorf("ValidateEmail(%q) with env blocklist = %v, want ErrDisposableEmail", addr, err)
			}
		}
		if err := ValidateEmail("a@notnewburner.example"); err != nil {
			t.Errorf("partial match should stay allowed: %v", err)
		}
	})

	t.Run("IAM_ALLOWED_EMAIL_DOMAINS overrides built-in and env blocklist", func(t *testing.T) {
		t.Setenv(EnvBlockedEmailDomains, "custom-block.example")
		t.Setenv(EnvAllowedEmailDomains, "duck.com, sub.skidder.wtf, custom-block.example")

		for _, addr := range []string{
			"a@duck.com",
			"a@sub.duck.com",
			"a@sub.skidder.wtf",
			"a@custom-block.example",
		} {
			if err := ValidateEmail(addr); err != nil {
				t.Errorf("ValidateEmail(%q) with allowlist override = %v, want nil", addr, err)
			}
		}
		// Unexempted siblings and root remain blocked.
		for _, addr := range []string{
			"a@skidder.wtf",
			"a@other.skidder.wtf",
			"a@mailinator.com",
		} {
			if err := ValidateEmail(addr); !errors.Is(err, ErrDisposableEmail) {
				t.Errorf("ValidateEmail(%q) should stay blocked, got %v", addr, err)
			}
		}
	})
}
