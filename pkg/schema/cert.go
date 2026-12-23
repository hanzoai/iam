// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"strings"

	"hanzo.ai/orm"
)

// AlgMLDSA65 is the canonical post-quantum JWT signing algorithm (FIPS 204,
// NIST security level 3). It is the default signing and verification algorithm
// across IAM.
const AlgMLDSA65 = "MLDSA65"

// NormalizeCryptoAlgorithm canonicalizes a signing algorithm identifier
// (trimmed, uppercased, hyphens stripped — e.g. "ml-dsa-65" -> "MLDSA65").
func NormalizeCryptoAlgorithm(alg string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(alg), "-", ""))
}

// IsPostQuantumAlgorithm reports whether alg names a supported post-quantum
// signing algorithm (MLDSA65).
func IsPostQuantumAlgorithm(alg string) bool {
	return NormalizeCryptoAlgorithm(alg) == AlgMLDSA65
}

// IsRetiredECDSAAlgorithm reports whether alg names a retired NIST ECDSA
// signing algorithm (ES256, ES384, ES512, ECDSA, P256, P384, P521). Classical
// ECDSA is permanently disabled for IAM signing certs (even with LegacyInterop).
func IsRetiredECDSAAlgorithm(alg string) bool {
	switch NormalizeCryptoAlgorithm(alg) {
	case "ES256", "ES384", "ES512", "ECDSA", "P256", "P384", "P521":
		return true
	default:
		return false
	}
}

// IsLegacyClassicalAlgorithm reports whether alg names a legacy classical
// signing algorithm (RSA or ECDSA: RS256, RS384, RS512, PS256, PS384, PS512,
// ES256, ES384, ES512, RSA, ECDSA). Classical RSA algorithms are refused unless
// explicitly opted into via Cert.LegacyInterop (for cert creation/signing) and
// CryptoPolicy.AllowLegacyClassicalCrypto (for token verification); classical
// ECDSA algorithms are refused unconditionally.
func IsLegacyClassicalAlgorithm(alg string) bool {
	switch NormalizeCryptoAlgorithm(alg) {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ES256", "ES384", "ES512", "RSA", "ECDSA":
		return true
	default:
		return false
	}
}

// Cert is a signing / TLS certificate together with its key material (v1
// the legacy surface `cert`, v2 kind "certs"). IAM signs the OIDC tokens it issues with a
// Cert's private key and publishes the certificate so relying parties can
// verify them; an SSL-type Cert instead fronts an ACME-issued domain
// certificate and tracks its renewal. CryptoAlgorithm, BitSize, and
// ExpireInYears drive key generation (RSA / ECDSA / RSA-PSS, and the
// post-quantum ML-DSA raw-key path); Provider, Account, AccessKey, and
// AccessSecret hold the ACME provider credentials used to obtain and renew SSL
// material. Field complete against the v1 row so no key, credential, or expiry
// stamp is lost on migration. Identity is the (Owner, Name) pair; the orm
// string key is "owner/name".
//
// CreatedTime is the RFC3339 creation stamp carried verbatim from v1, distinct
// from the orm-managed CreatedAt / UpdatedAt on the embedded Model. Certificate
// and PrivateKey hold PEM text for x509 certs and raw base64 key material for
// ML-DSA certs — but only Certificate is stored: the private half is not a
// column and is filled on load from internal/keyring (see the field).
type Cert struct {
	orm.Model[Cert]

	Owner       string `json:"owner" orm:"index"`
	Name        string `json:"name" orm:"index"`
	CreatedTime string `json:"createdTime" orm:"index" url:"-"`

	DisplayName     string `json:"displayName" url:"-"`
	Scope           string `json:"scope" url:"-"`
	Type            string `json:"type" url:"-"`
	CryptoAlgorithm string `json:"cryptoAlgorithm" url:"-"`
	// LegacyInterop explicitly opts a signing Cert into a legacy classical
	// algorithm (RS256, RS512, ES256, ES384, ES512).
	//
	// WARNING: Enabling legacy classical cryptography exposes tokens signed by
	// this Cert to quantum-vulnerable algorithms (Shor's algorithm against
	// RSA/ECDSA). Omit this field (default false) to enforce native
	// post-quantum ML-DSA-65 (FIPS 204).
	LegacyInterop bool `json:"legacyInterop,omitempty" url:"-"`
	BitSize       int  `json:"bitSize" url:"-"`
	ExpireInYears int  `json:"expireInYears" url:"-"`

	ExpireTime       string `json:"expireTime" url:"-"`
	DomainExpireTime string `json:"domainExpireTime" url:"-"`
	Provider         string `json:"provider" url:"-"`
	Account          string `json:"account" url:"-"`
	AccessKey        string `json:"accessKey" url:"-"`
	AccessSecret     string `json:"accessSecret" url:"-"`

	Certificate string `json:"certificate" url:"-"`

	// PrivateKey is IN MEMORY ONLY. `json:"-"` is what makes that true for this
	// store: every orm backend persists an entity as json.Marshal(entity) — sqlite
	// and zap alike — so the json tag IS the storage contract, and a field it
	// excludes reaches no row from any write path: the seed, the admin CRUD, or one
	// nobody has written yet. `xorm:"-"` and `db:"-"` say the same to the two column
	// mappers this orm does not consult today, so the promise survives a backend
	// that DID read them. pkg/store/certkey_test.go holds the store to it.
	//
	// This key signs every token this IAM issues, for every org, so the set of
	// places it can be read from is worth keeping to one: a live process that the
	// deployment handed it to.
	//
	// The value is filled on load by internal/keyring, from the material the
	// deployment mounts. Everything downstream — the signer, the verifier, the
	// JWKS, the session-cookie key — reads this field exactly as it always did.
	// Excluding it from JSON also takes key material off the API in BOTH
	// directions: it is neither served nor accepted.
	PrivateKey string `json:"-" xorm:"-" db:"-"`
}

// SigningCertOf names an organization's own ML-DSA-65 signing cert, the cert a new
// application of that organization signs with when it states none: an application
// declared without one and a client created by dynamic registration.
func SigningCertOf(org string) string { return "cert-" + org + "-mldsa65" }

// CertDelegation is the Scope of the one kind of signing Cert the JWKS never
// publishes: the key delegated tokens are signed with (iam LLM.md "Delegation").
//
// A delegated token is a person's credential confined to model calls, and the
// confinement lives in a claim (Inference) that only cloud and IAM read. Every
// other verifier in the estate checks a signature against the public JWKS and
// reads the person off the claims, so a token signed by a published key IS the
// person to all of them, whatever its scope says. Signing with a key no public
// verifier holds is what makes them refuse it without having to understand it:
// the token's `kid` names nothing they can resolve.
//
// It signs nothing else. An application naming it signs no token (signerFor), a
// token it signed that is not confined does not verify here (parseToken), and it
// keys no session MAC (store.PlatformSigningCert). Its public half is served only
// to a client allowed to delegate, over an authenticated read.
const CertDelegation = "delegation"

// Delegates reports whether the cert is a delegation key (CertDelegation).
func (c *Cert) Delegates() bool { return c != nil && c.Scope == CertDelegation }

// CertTenant is the Scope of an ORGANIZATION'S OWN signing Cert: a key IAM
// generated for one org's applications and holds in the org's custody (the
// keyring Vault), never in the deployment's platform mount. It is owned by that
// org, signs only for that org's applications, and is published only in that
// org's own JWKS under the org's own issuer (iam LLM.md "Tenant certs"). It is
// never a platform kid: no platform verifier resolves it, and nothing it signs
// carries a platform issuer.
const CertTenant = "tenant"

// Tenant reports whether the cert is an organization's own signing cert
// (CertTenant).
func (c *Cert) Tenant() bool { return c != nil && c.Scope == CertTenant }

// Mask returns a copy of the cert with its secret material removed — the one
// place a Cert is prepared to cross the API. The private key signs every token
// this IAM issues: it is mounted by the deployment, held in memory, signs in
// process, and is never stored and never served.
// Relying parties read the PUBLIC half from the JWKS (RFC 7517), which is
// derived from Certificate. AccessSecret is the ACME/DNS provider credential and
// is secret for the same reason. Returns nil for a nil cert.
func (c *Cert) Mask() *Cert {
	if c == nil {
		return nil
	}
	m := *c
	m.PrivateKey, m.AccessSecret = "", ""
	return &m
}
