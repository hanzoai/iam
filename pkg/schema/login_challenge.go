// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "hanzo.ai/orm"

// LoginChallenge is a half-finished authentication ceremony: the server-side
// memory of a sign-in that has proven one thing and must prove another before a
// token exists. The MFA gate mints one when a password verifies but the second
// factor is outstanding, and it is consumed exactly once by the finishing
// request.
//
// v1 keeps this in a beego cookie session — MfaSessionUserId (object/mfa.go:51).
// v2 has no key/value session store, so the state is an owner-scoped row and the
// client holds only its opaque id.
//
// It is a SIBLING of Token, never a Token with borrowed fields: /v1/iam/oauth/token
// resolves a grant by Code and mints from it, so a challenge filed there would sit
// on the redemption path wearing a fictional Application and Scope — an access
// token waiting to be minted from a half-authenticated ceremony. It is also
// DISTINCT from the web3 Challenge (schema.Challenge, the CAIP-122 nonce): that is
// a pre-auth anti-replay token with no principal, this is bound to a KNOWN subject.
//
// Identity is the (Owner, Name) pair; the orm string key is "owner/name". Name is
// the opaque id the client returns; Id carries orm:"index" because the client
// presents the id alone. Subject is the "owner/name" of the principal the ceremony
// is for — the ONE place a finish learns whom it is acting as (never a request
// parameter). Payload is the kind's own state: the just-used verification type for
// an MFA challenge, the pinned authorize request for a federated one. Used makes it
// one-shot; ExpireIn (unix) bounds it.
//
// Offered is what may ANSWER it — the second factors the sign-in was held offering.
// It is a property of the challenge rather than of either kind's payload, because
// both kinds have one and the answer is checked against the offer for both. Deciding
// it once, here, is also what makes the check honest: a finish that recomputed the
// offer would follow the account as it changed between the hold and the answer, and
// the finish that had NO offer to check accepted any factor at all — an
// authenticator-only account was passable with an emailed code.
type LoginChallenge struct {
	orm.Model[LoginChallenge]

	Owner       string `json:"owner" orm:"index"`
	Name        string `json:"name" orm:"index"`
	CreatedTime string `json:"createdTime"`

	Kind     string   `json:"kind"`
	Subject  string   `json:"subject"`
	Payload  string   `json:"payload"`
	Offered  []string `json:"offered"`
	Used     bool     `json:"used"`
	ExpireIn int64    `json:"expireIn"`

	// Tries counts the answers given and Sends the codes asked for; each is bounded,
	// so a held sign-in forgives a mistyped digit and cannot be guessed at or used to
	// flood a phone.
	Tries int `json:"tries,omitempty"`
	Sends int `json:"sends,omitempty"`
	// TriedAt (unix) is the latest answer: the account's wrong answers are counted by
	// when they were given, not by when the sign-in began.
	TriedAt int64 `json:"triedAt,omitempty"`
	// Step is the authenticator time step that finished this ceremony. A later
	// sign-in must present a newer one (RFC 6238 §5.2).
	Step int64 `json:"step,omitempty"`
	// Enroll marks a ceremony that proves a factor the account already holds BEFORE
	// another may be added. Finishing it opens enrollment and never a session.
	Enroll bool `json:"enroll,omitempty"`
	// Purpose is what the sign-in it holds is for, as a one-time code's is
	// (VerificationRecord.Purpose): "" for any, or the one application not of the
	// platform's it began through, which it finishes through and whose codes it is
	// answered with.
	Purpose string `json:"purpose,omitempty"`
	// Proved is when the person it is for was proven (Unix seconds); what it
	// resumes is refused to an account that voided its sign-ins since.
	Proved int64 `json:"proved"`

	Lapse string `json:"lapse,omitempty" orm:"index"`
}
