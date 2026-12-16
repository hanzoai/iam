// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"errors"
	"strings"

	"hanzo.ai/orm"
)

const (
	// SshKeyKindUser marks an SSH public key belonging to a person (authenticates
	// that user across authorized repositories in their org).
	SshKeyKindUser = "user"
	// SshKeyKindDeploy marks a single-repository SSH key (optionally read-only).
	SshKeyKindDeploy = "deploy"
)

var allowedSshKeyPrefixes = []string{
	"ssh-ed25519 ",
	"ssh-rsa ",
	"ecdsa-sha2-nistp256 ",
	"ecdsa-sha2-nistp384 ",
	"ecdsa-sha2-nistp521 ",
	"sk-ssh-ed25519@openssh.com ",
	"sk-ecdsa-sha2-nistp256@openssh.com ",
}

// SshKey binds an SSH public key fingerprint to a Hanzo IAM organization and
// principal (or to a single repository when Kind == SshKeyKindDeploy).
//
// Storing SSH keys in IAM makes IAM the single identity authority shared by
// Hanzo Cloud (`/v1/git/keys`) and Hanzo Factory SSH transport (`ssh.hanzo.ai`),
// eliminating duplicate per-app key tables.
type SshKey struct {
	orm.Model[SshKey]

	Owner   string `json:"owner" orm:"index"` // organization
	User    string `json:"user" orm:"index"`  // creator user.Name
	Project string `json:"project,omitempty" orm:"index"`
	Repo    string `json:"repo,omitempty" orm:"index"` // empty for user keys

	Fingerprint string `json:"fingerprint" orm:"uniqueIndex"`
	Title       string `json:"title"`
	Kind        string `json:"kind" orm:"index"` // user | deploy
	ReadOnly    bool   `json:"readOnly"`
	PublicKey   string `json:"publicKey"`
	CreatedTime string `json:"createdTime"`
}

// ValidateSshPublicKey normalizes and validates a single authorized_keys line.
// It rejects private key material, multi-line payloads, authorized_keys options
// prefixes (such as `command=` or `environment=`), and retired algorithms (DSA).
func ValidateSshPublicKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("ssh key is empty")
	}
	if strings.Contains(trimmed, "PRIVATE KEY") {
		return "", errors.New("private keys must never be registered")
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("ssh key must be a single line")
	}
	matched := false
	for _, prefix := range allowedSshKeyPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			matched = true
			break
		}
	}
	if !matched {
		return "", errors.New("unsupported or retired ssh public key algorithm")
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 || len(fields[1]) < 16 {
		return "", errors.New("ssh key is missing base64 key material")
	}
	return trimmed, nil
}
