// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package sshca

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

const (
	// EnvPrivateKey holds the PEM-encoded SSH CA private key (injected from KMS).
	// Literal "\n" escapes are normalized for single-line secret values.
	EnvPrivateKey = "IAM_SSH_CA_PRIVATE_KEY"
	// EnvPrivateKeyFile points to a mounted PEM file containing the SSH CA private key.
	EnvPrivateKeyFile = "IAM_SSH_CA_PRIVATE_KEY_FILE"
	// EnvExtraPublicKeys holds optional additional authorized_keys lines (newline- or
	// semicolon-separated) published alongside the active CA public key during rotation.
	EnvExtraPublicKeys = "IAM_SSH_CA_EXTRA_PUBLIC_KEYS"
	// EnvTokenAudiences configures comma-separated bearer token audiences accepted for
	// minting SSH certificates.
	EnvTokenAudiences = "IAM_SSH_CA_TOKEN_AUDIENCES"
	// EnvAllowedAudiences configures comma-separated target audiences permitted in the
	// certificate's aud@hanzo.ai extension.
	EnvAllowedAudiences = "IAM_SSH_CA_ALLOWED_AUDIENCES"
	// EnvKeyComment sets the authorized_keys comment published by GET /v1/iam/ssh/ca.
	EnvKeyComment = "IAM_SSH_CA_COMMENT"

	defaultKeyComment = "hanzo-iam-ssh-ca"
	minRSABits        = 3072
)

// ErrNotConfigured is returned whenever the SSH CA private key is unset.
// The authority fails closed: it never synthesizes an ephemeral key.
var ErrNotConfigured = errors.New("ssh ca is not configured")

// Authority holds the active SSH CA signer and the full set of published CA
// public keys (active + optional rotation keys).
type Authority struct {
	Signer      gossh.Signer
	PublicKeys  []gossh.PublicKey
	Comment     string
	Fingerprint string
}

// Provider resolves the currently active Authority. Callers supply an explicit
// Provider or fall back to EnvProvider, which reads KMS-injected env/files.
type Provider interface {
	Authority() (*Authority, error)
}

// StaticProvider wraps a fixed Authority (used when embedding or in tests).
type StaticProvider struct {
	Auth *Authority
	Err  error
}

// Authority returns the statically configured Authority or ErrNotConfigured.
func (s StaticProvider) Authority() (*Authority, error) {
	if s.Err != nil {
		return nil, s.Err
	}
	if s.Auth == nil {
		return nil, ErrNotConfigured
	}
	return s.Auth, nil
}

// NewAuthority constructs an Authority from an already-parsed signer and optional
// extra public keys (for rotation). Rejects retired/NIST-ECDSA key algorithms.
func NewAuthority(signer gossh.Signer, extraPubs []gossh.PublicKey, comment string) (*Authority, error) {
	if signer == nil {
		return nil, ErrNotConfigured
	}
	if err := validateApprovedKey(signer.PublicKey()); err != nil {
		return nil, fmt.Errorf("ssh ca signing key rejected: %w", err)
	}
	if comment == "" {
		comment = defaultKeyComment
	}
	pubs := make([]gossh.PublicKey, 0, 1+len(extraPubs))
	pubs = append(pubs, signer.PublicKey())
	seen := map[string]bool{gossh.FingerprintSHA256(signer.PublicKey()): true}
	for _, k := range extraPubs {
		if k == nil {
			continue
		}
		if err := validateApprovedKey(k); err != nil {
			return nil, fmt.Errorf("ssh ca extra public key rejected: %w", err)
		}
		fp := gossh.FingerprintSHA256(k)
		if !seen[fp] {
			seen[fp] = true
			pubs = append(pubs, k)
		}
	}
	return &Authority{
		Signer:      signer,
		PublicKeys:  pubs,
		Comment:     comment,
		Fingerprint: gossh.FingerprintSHA256(signer.PublicKey()),
	}, nil
}

// AuthorizedKeys renders all published CA public keys as OpenSSH authorized_keys
// lines, matching the contract read by hanzoai/git services/auth/sshcert.go.
func (a *Authority) AuthorizedKeys() string {
	var b strings.Builder
	for _, k := range a.PublicKeys {
		line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))
		if a.Comment != "" {
			b.WriteString(line)
			b.WriteByte(' ')
			b.WriteString(a.Comment)
			b.WriteByte('\n')
		} else {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// EnvProvider loads the SSH CA authority from IAM_SSH_CA_PRIVATE_KEY or
// IAM_SSH_CA_PRIVATE_KEY_FILE and caches the parsed signer keyed by source input.
type EnvProvider struct {
	mu      sync.Mutex
	lastKey string
	auth    *Authority
}

// DefaultProvider is the process-wide env/KMS-backed CA provider.
var DefaultProvider Provider = &EnvProvider{}

// Authority resolves and caches the SSH CA authority from environment/files.
// Fails closed with ErrNotConfigured when no CA key is present.
func (p *EnvProvider) Authority() (*Authority, error) {
	rawPEM := strings.TrimSpace(os.Getenv(EnvPrivateKey))
	keyFile := strings.TrimSpace(os.Getenv(EnvPrivateKeyFile))
	extraRaw := strings.TrimSpace(os.Getenv(EnvExtraPublicKeys))
	comment := strings.TrimSpace(os.Getenv(EnvKeyComment))
	if comment == "" {
		comment = defaultKeyComment
	}

	var pemBytes []byte
	var cacheTag string
	switch {
	case rawPEM != "":
		normalized := strings.ReplaceAll(rawPEM, `\n`, "\n")
		pemBytes = []byte(normalized)
		cacheTag = "env:" + normalized + "|extra:" + extraRaw + "|comment:" + comment
	case keyFile != "":
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", EnvPrivateKeyFile, err)
		}
		pemBytes = b
		cacheTag = "file:" + keyFile + ":" + string(b) + "|extra:" + extraRaw + "|comment:" + comment
	default:
		p.mu.Lock()
		p.lastKey = ""
		p.auth = nil
		p.mu.Unlock()
		return nil, ErrNotConfigured
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.auth != nil && p.lastKey == cacheTag {
		return p.auth, nil
	}

	signer, err := gossh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ssh ca private key: %w", err)
	}
	extraPubs, err := parseExtraPublicKeys(extraRaw)
	if err != nil {
		return nil, err
	}
	auth, err := NewAuthority(signer, extraPubs, comment)
	if err != nil {
		return nil, err
	}
	p.lastKey = cacheTag
	p.auth = auth
	return auth, nil
}

func parseExtraPublicKeys(raw string) ([]gossh.PublicKey, error) {
	if raw == "" {
		return nil, nil
	}
	replaced := strings.ReplaceAll(raw, ";", "\n")
	var out []gossh.PublicKey
	for _, line := range strings.Split(replaced, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", EnvExtraPublicKeys, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// validateApprovedKey enforces IAM's key-algorithm policy: Ed25519, FIDO2 Ed25519,
// FIPS 204 ML-DSA SSH keys, and RSA >= 3072 bits are accepted; classical NIST
// ECDSA (ecdsa-sha2-nistp*) and retired DSA keys are rejected.
func validateApprovedKey(pub gossh.PublicKey) error {
	if pub == nil {
		return errors.New("public key is nil")
	}
	if _, isCert := pub.(*gossh.Certificate); isCert {
		return errors.New("ssh certificate cannot be signed as a user public key")
	}
	kt := pub.Type()
	switch {
	case kt == gossh.KeyAlgoED25519,
		kt == gossh.KeyAlgoSKED25519,
		strings.HasPrefix(kt, "ssh-mldsa-"):
		return nil
	case kt == gossh.KeyAlgoRSA:
		cpk, ok := pub.(gossh.CryptoPublicKey)
		if !ok {
			return errors.New("unable to inspect rsa key size")
		}
		rsaPub, ok := cpk.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rsaPub.N.BitLen() < minRSABits {
			return fmt.Errorf("rsa key must be at least %d bits", minRSABits)
		}
		return nil
	case strings.HasPrefix(kt, "ecdsa-sha2-"), strings.HasPrefix(kt, "sk-ecdsa-sha2-"):
		return errors.New("nist ecdsa ssh keys are disabled; use ssh-ed25519 or ssh-mldsa")
	default:
		return fmt.Errorf("unsupported ssh public key type %q", kt)
	}
}
