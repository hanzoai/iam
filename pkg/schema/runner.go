// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "hanzo.ai/orm"

// RunnerCredential is the record behind one runner credential (internal/oidc
// runner_credential.go): the long-lived assertion a person holds so that a runner
// of the Factory can exchange it for short access tokens of one owner. The assertion
// names only this row's id; the row is what IAM trusts, so revoking it, or losing
// the person behind it, ends the credential at its next exchange.
//
// It is a kind of its own and not a Token: Token rows are the grants a person's
// sessions hold and are written through the tokens CRUD, which an organization's
// administrator reaches. A runner credential is written only by the issue endpoint.
//
// Owner is the owner of the application the credential is for (the reserved admin
// org), and Name is the credential's id, so the orm key is "owner/name". The
// credential's own owner is Org: the organization it acts for and bills, or the
// issuing person's home org when it is a person's own.
type RunnerCredential struct {
	orm.Model[RunnerCredential]

	Owner       string `json:"owner" orm:"index"`
	Name        string `json:"name" orm:"index"`
	CreatedTime string `json:"createdTime" orm:"index"`

	// Org is the organization the credential acts for and bills to; for a person's
	// own credential it is that person's home org. An organization's deletion
	// removes its credentials (store.orgRows).
	Org string `json:"org" orm:"index"`
	// Kind is "person" or "org", and For is whom: the person's subject, or the org.
	Kind string `json:"kind"`
	For  string `json:"for"`
	// Subject is the issuing person's `sub`, and User their (owner/name) key. The
	// credential acts as that person and ends with their account.
	Subject string `json:"subject"`
	User    string `json:"user" orm:"index"`
	// Client is the application the credential is for (its client id), which is the
	// audience and `azp` of every access token it yields.
	Client string `json:"client"`
	// Label is what the issuer called it, for the person who lists or revokes it.
	Label string `json:"label,omitempty"`

	// Expires is when the credential stops being exchangeable, RFC 3339 in UTC.
	Expires string `json:"expires"`
	// Used is the last exchange of the credential, RFC 3339 in UTC; empty for one
	// never exchanged.
	Used string `json:"used,omitempty"`

	Revoked     bool   `json:"revoked,omitempty"`
	RevokedBy   string `json:"revokedBy,omitempty"`
	RevokedTime string `json:"revokedTime,omitempty"`
}
