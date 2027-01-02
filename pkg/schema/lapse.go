// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "time"

// A short-lived row LAPSES: End is the unix second after which nothing it holds
// can be used, and 0 when the row does not say, which means it is kept.
//
// Lapse is End written as a fixed-width UTC timestamp, so that it sorts and
// compares as text. It only says when a row is worth looking at: removal is
// decided again from the row itself (store.Reap). It is set on every write of
// the model and never moves earlier, so a removal that found the row still
// needed can put it off. The field carries no orm:"index" on purpose: the orm
// would build it with a plain CREATE INDEX on first query, blocking writes. The
// operator makes the index (LLM.md).

// CodeTTL is how long a one-time verification code is accepted.
const CodeTTL = 10 * time.Minute

// Stamp is the Lapse spelling of a unix second.
func Stamp(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// lapse is the Lapse of a row whose end is end and whose current value is was.
func lapse(was string, end int64) string {
	if end <= 0 {
		return ""
	}
	return max(was, Stamp(end))
}

// End is the latest second any credential on the row is good for. A credential
// the row holds without stating its expiry makes the answer 0, and so does a
// UserCode: a device authorization and an agent registration are looked up long
// after their code expired.
func (t *Token) End() int64 {
	if t.UserCode != "" {
		return 0
	}
	var end int64
	if t.Code != "" {
		if t.CodeExpireIn <= 0 {
			return 0
		}
		end = t.CodeExpireIn
	}
	if t.RefreshToken != "" || t.RefreshTokenHash != "" {
		if t.RefreshExpireIn <= 0 {
			return 0
		}
		end = max(end, t.RefreshExpireIn)
	}
	if t.AccessToken != "" || t.AccessTokenHash != "" {
		issued := t.Issued()
		if t.ExpiresIn <= 0 || issued == 0 {
			return 0
		}
		// A code is redeemed by CodeExpireIn at the latest (Grants).
		end = max(end, max(issued, t.CodeExpireIn)+int64(t.ExpiresIn))
	}
	return end
}

// BeforeCreate stamps Lapse. CreatedAt is set first because End reads it.
func (t *Token) BeforeCreate() error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	t.Lapse = lapse(t.Lapse, t.End())
	return nil
}

// BeforeUpdate stamps Lapse.
func (t *Token) BeforeUpdate(*Token) error {
	t.Lapse = lapse(t.Lapse, t.End())
	return nil
}

// End is ExpireIn.
func (c *LoginChallenge) End() int64 { return max(c.ExpireIn, 0) }

// BeforeCreate stamps Lapse.
func (c *LoginChallenge) BeforeCreate() error {
	c.Lapse = lapse(c.Lapse, c.End())
	return nil
}

// BeforeUpdate stamps Lapse.
func (c *LoginChallenge) BeforeUpdate(*LoginChallenge) error {
	c.Lapse = lapse(c.Lapse, c.End())
	return nil
}

// End is when the code stops being accepted.
func (v *VerificationRecord) End() int64 {
	if v.Time <= 0 {
		return 0
	}
	return v.Time + int64(CodeTTL/time.Second)
}

// BeforeCreate stamps Lapse.
func (v *VerificationRecord) BeforeCreate() error {
	v.Lapse = lapse(v.Lapse, v.End())
	return nil
}

// BeforeUpdate stamps Lapse.
func (v *VerificationRecord) BeforeUpdate(*VerificationRecord) error {
	v.Lapse = lapse(v.Lapse, v.End())
	return nil
}

// End is ExpireTime.
func (c *Challenge) End() int64 {
	at, err := time.Parse(time.RFC3339, c.ExpireTime)
	if err != nil {
		return 0
	}
	return at.Unix()
}

// End is ExpireIn.
func (s *FederationState) End() int64 { return max(s.ExpireIn, 0) }
