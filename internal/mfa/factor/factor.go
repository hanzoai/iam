// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package factor

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/seal"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Package factor is the pure multi-factor DOMAIN — what a factor IS, whether a
// passcode verifies, which factors a user has, whether the org demands one, and
// how that state is written. It is the ONE implementation both the enrollment
// surface (internal/mfa) and the login-time second-factor gate (internal/oidc)
// call, so the Verify the challenge runs is the one enrollment's setup check uses
// and the Save every MFA write goes through cannot drift apart.
//
// It is a LEAF: it imports only store, schema and seal, never authz or oidc. That is what
// lets the gate (in oidc, which authz imports) use it without an import cycle,
// while the enrollment surface (which does need authz) uses it too — one domain,
// two callers, no duplication. Radius and push are deliberately absent: no v2
// provider transport serves them, and a factor listed as available but unservable
// is an unusable challenge.

// The factor types, verbatim from v1 (object/mfa.go:42-48). "app" is TOTP — the
// name is v1's and it is in the serialized payload, so it does not get "improved".
const (
	App      = "app"
	SMS      = "sms"
	Email    = "email"
	WebAuthn = "webauthn"
)

// EnvRequire2FAOrgs names the comma-separated organizations whose human users
// MUST hold a strong second factor (TOTP authenticator app or WebAuthn passkey).
// When unset, DefaultRequire2FAOrgs ("admin,hanzo") applies — fail-closed out
// of the box even when Organization.MfaItems is null or empty in the store.
// Explicitly setting the variable to "" disables the built-in default org list
// (per-organization MfaItems still apply).
const (
	EnvRequire2FAOrgs     = "IAM_REQUIRE_2FA_ORGS"
	DefaultRequire2FAOrgs = "admin,hanzo"
)

// Types lists the factors this package can project, in v1's order. It bounds
// AllProps: a factor absent here is never offered on a challenge.
var Types = []string{SMS, Email, App}

// errNoUser is the ONE answer to an unresolvable MFA subject.
var errNoUser = errors.New("user doesn't exist")

// Enroll generates a fresh TOTP secret for userID ("owner/name") and the
// otpauth:// URL that encodes it, using the RFC 6238 defaults every authenticator
// app assumes (the same totp.Generate defaults the enrollment surface uses). It
// persists NOTHING: enrollment is stateless and client-held until enable commits
// it.
func Enroll(userID, issuer string) (secret, url string, err error) {
	if issuer == "" {
		issuer = "Hanzo"
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: userID})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// Verify reports whether passcode is currently valid for secret. It is the ONE
// TOTP verification point — enrollment's setup check and the login challenge call
// this same function, so they cannot drift apart. totp.Validate accepts the
// adjacent windows (skew 1), tolerating clock drift.
func Verify(secret, passcode string) bool {
	if secret == "" || passcode == "" {
		return false
	}
	return totp.Validate(passcode, secret)
}

// Step is the time step passcode is valid for on u's authenticator, accepting the
// same adjacent windows [Verify] does. The caller refuses a step the account has
// already finished with. A sealed secret that does not open is an error.
func Step(u *schema.User, passcode string, now time.Time) (int64, bool, error) {
	if u.TotpSecret == "" || passcode == "" {
		return 0, false, nil
	}
	secret, err := seal.Open(u.TotpSecret, u.Anchor(), seal.TOTP)
	if err != nil {
		return 0, false, err
	}
	for _, skew := range []int64{0, -1, 1} {
		at := now.Unix()/period + skew
		want, err := totp.GenerateCode(secret, time.Unix(at*period, 0))
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(strings.TrimSpace(passcode))) == 1 {
			return at, true, nil
		}
	}
	return 0, false, nil
}

// Protect puts u's factor material in the form a row keeps it: the authenticator
// secret sealed under the current key, every recovery code a digest. It reports
// whether anything changed, and leaves u's own slice unwritten. Codes are
// converted first, so a secret that does not open does not keep them clear.
// Hashing codes is slow: call it outside a row lock.
func Protect(u *schema.User) (bool, error) {
	changed := false
	if slices.ContainsFunc(u.RecoveryCodes, Bare) {
		codes := slices.Clone(u.RecoveryCodes)
		for i, code := range codes {
			if !Bare(code) {
				continue
			}
			digest, err := HashRecovery(code)
			if err != nil {
				return false, err
			}
			codes[i] = digest
		}
		u.RecoveryCodes, changed = codes, true
	}
	sealed, err := sealSecret(u)
	return changed || sealed, err
}

// sealSecret seals u's authenticator secret under the current key, reporting
// whether it changed. On error the secret is left as it was.
func sealSecret(u *schema.User) (bool, error) {
	if u.TotpSecret == "" || seal.Current(u.TotpSecret) {
		return false, nil
	}
	secret, err := seal.Open(u.TotpSecret, u.Anchor(), seal.TOTP)
	if err != nil {
		return false, err
	}
	sealed, err := seal.Seal(secret, u.Anchor(), seal.TOTP)
	if err != nil {
		return false, err
	}
	u.TotpSecret = sealed
	return true, nil
}

// Bare reports whether a stored recovery code is still the code itself.
func Bare(code string) bool { return code != "" && !isBcrypt(code) }

// Bind moves u's sealed values from the anchor they were sealed under to u's
// own, for a row whose owner or name is changing.
func Bind(u *schema.User, from string) error {
	to := u.Anchor()
	if from == to {
		return nil
	}
	for _, f := range []struct {
		value   *string
		purpose string
	}{{&u.PasswordHash, seal.Password}, {&u.TotpSecret, seal.TOTP}} {
		if !seal.Sealed(*f.value) {
			continue
		}
		plain, err := seal.Open(*f.value, from, f.purpose)
		if err != nil {
			return err
		}
		if *f.value, err = seal.Seal(plain, to, f.purpose); err != nil {
			return err
		}
	}
	return nil
}

// period is the RFC 6238 time step in seconds, the default every authenticator uses.
const period = 30

// recoveryBytes is the entropy behind one recovery code: 20 bytes → 32 base32
// characters, the same strength as the TOTP secret it backs up.
const recoveryBytes = 20

// MintRecovery returns one fresh recovery code, in the clear, for the user to write
// down. It asks crypto/rand for a secret directly (not a formatted identifier).
func MintRecovery() (string, error) {
	b := make([]byte, recoveryBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)), nil
}

// HashRecovery is the digest a recovery code is STORED as. A recovery code is a
// bearer credential verified by equality alone, so — unlike the TOTP secret, which
// the verifier needs back in the clear — it hashes like a password.
func HashRecovery(plain string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	return string(h), err
}

// HashRecoveryCodes digests each plaintext recovery code for storage — enrollment
// hands the user the plaintext (the QR's backup code) exactly once and keeps only
// the digest, so a database dump exposes no usable recovery credential.
func HashRecoveryCodes(plain []string) ([]string, error) {
	out := make([]string, 0, len(plain))
	for _, p := range plain {
		h, err := HashRecovery(p)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// UseRecovery consumes one of the user's recovery codes, reporting whether code
// matched. A hit is DELETED from u.RecoveryCodes in place — one-time use — and the
// caller persists the row.
//
// Stored codes are bcrypt digests. A code migrated from v1 is plaintext until
// [Protect] converts it after a sign-in, and is compared literally until then. The
// algorithm is a property of the stored value.
func UseRecovery(u *schema.User, code string) bool {
	return SpendRecovery(u, MatchRecovery(u, code))
}

// MatchRecovery returns the stored recovery code that code matches, "" for none. It
// is the slow half of [UseRecovery], and it changes nothing.
func MatchRecovery(u *schema.User, code string) string {
	if u == nil || code == "" {
		return ""
	}
	for _, stored := range u.RecoveryCodes {
		if recoveryMatches(stored, code) {
			return stored
		}
	}
	return ""
}

// SpendRecovery removes a stored recovery code from u, reporting whether u still had
// it. Two requests that matched one code spend it once.
func SpendRecovery(u *schema.User, stored string) bool {
	if u == nil || stored == "" {
		return false
	}
	for i, have := range u.RecoveryCodes {
		if have == stored {
			u.RecoveryCodes = append(u.RecoveryCodes[:i:i], u.RecoveryCodes[i+1:]...)
			return true
		}
	}
	return false
}

// recoveryMatches compares one presented code against one stored value, choosing
// the comparison from what the value IS: a bcrypt digest is verified with bcrypt,
// a v1-era plaintext by equality.
func recoveryMatches(stored, code string) bool {
	if isBcrypt(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(code)) == nil
	}
	return stored != "" && subtle.ConstantTimeCompare([]byte(stored), []byte(code)) == 1
}

// isBcrypt reports whether s is a bcrypt digest by asking the library's own parser
// (bcrypt.Cost), so the answer comes from the format itself rather than a guess.
func isBcrypt(s string) bool {
	_, err := bcrypt.Cost([]byte(s))
	return err == nil
}

// Enabled reports whether the user has multi-factor sign-in on. The predicate is
// PreferredMfaType != "" and nothing else (v1 object/user.go:1641): the per-factor
// enabled flags say which factors exist, not whether the gate runs.
//
// It is only a truthful answer while [Prefer] is the sole writer of that column,
// which is the invariant Prefer exists to hold: a preferred factor nobody enrolled
// told the gate "this account has a second factor" and then left it nothing to ask
// for, so the sign-in reported MFA on and required the password alone.
func Enabled(u *schema.User) bool { return u != nil && u.PreferredMfaType != "" }

// Has reports whether the account actually HOLDS mfaType — the material to verify
// it with is on the row. It is [Props]'s own answer, named so that a policy decision
// about a factor reads as a predicate instead of a projection.
func Has(u *schema.User, mfaType string) bool { return Props(u, mfaType).Enabled }

// Held lists the factors the account holds, in [Types] order.
func Held(u *schema.User) []string {
	held := make([]string, 0, len(Types))
	for _, t := range Types {
		if Has(u, t) {
			held = append(held, t)
		}
	}
	return held
}

// Add records that the account now holds mfaType. secret is the verifier's material
// and is meaningful only for [App] — a delivered factor's "secret" is the address
// itself, which the row already carries, so possession is a flag.
//
// This and [Remove] are the ONLY writers of the per-factor columns. Before them
// MfaPhoneEnabled and MfaEmailEnabled had four readers and no writer at all: the
// gate consulted flags nothing could ever set, so a texted or emailed second factor
// was unreachable for every account that had not been edited in the database.
//
// It does not touch the preference — [Prefer] owns that, so "the account holds this"
// and "the account is asked for this first" stay two decisions.
func Add(u *schema.User, mfaType, secret string) {
	if u == nil {
		return
	}
	switch mfaType {
	case App:
		u.TotpSecret = secret
	case SMS:
		u.MfaPhoneEnabled = true
	case Email:
		u.MfaEmailEnabled = true
	}
}

// Remove records that the account no longer holds mfaType, discarding its verifier
// material. The preference is left to [Prefer], which repoints it at a factor that
// remains.
func Remove(u *schema.User, mfaType string) {
	if u == nil {
		return
	}
	switch mfaType {
	case App:
		u.TotpSecret = ""
	case SMS:
		u.MfaPhoneEnabled = false
	case Email:
		u.MfaEmailEnabled = false
	}
}

// ErrNotHeld is the refusal when a preference names a factor the account does not
// hold.
var ErrNotHeld = errors.New("that factor is not enrolled on this account")

// Prefer points the account's preferred factor at mfaType. It is the ONE writer of
// PreferredMfaType, and it holds the invariant the login gate depends on: the
// preferred type names a factor the account actually HOLDS.
//
// mfaType "" means "whatever is left" — it repoints at the first held factor and
// clears the column when none remains, which is what [Remove] needs so that dropping
// the preferred factor cannot leave the preference dangling.
//
// A named factor the account does not hold is refused with [ErrNotHeld] rather than
// stored. Storing it was the whole defect: PreferredMfaType accepted any string —
// "sms" with nothing enrolled, or "carrier-pigeon" — and since [Enabled] reads that
// column, the account reported multi-factor sign-in while the gate had no factor to
// challenge and let the password through alone.
func Prefer(u *schema.User, mfaType string) error {
	if u == nil {
		return errNoUser
	}
	if mfaType == "" {
		u.PreferredMfaType = ""
		if held := Held(u); len(held) > 0 {
			u.PreferredMfaType = held[0]
		}
		return nil
	}
	if !Has(u, mfaType) {
		return ErrNotHeld
	}
	u.PreferredMfaType = mfaType
	return nil
}

// Destination is where a DELIVERED factor's code is sent: the address the ACCOUNT
// holds, resolved from the factor type and from nothing a caller said. Empty means
// the account has no address for that factor, which is a refusal — a challenge
// cannot be answered over a channel the account does not own.
//
// It is domain, not transport, and it lives here rather than beside either caller
// because the send and the check MUST resolve the same address. When the challenge
// sends to one spelling and the verify looks up another, the correct code is refused;
// see otp.Receiver, which is the other half of that guarantee.
func Destination(u *schema.User, mfaType string) string {
	if u == nil {
		return ""
	}
	switch mfaType {
	case SMS:
		return store.NormalizePhone(u.Phone)
	case Email:
		return u.Email
	}
	return ""
}

// Delivered reports whether mfaType is a factor whose code has to be SENT — as
// opposed to [App], which the authenticator derives locally and which therefore
// works with no notify bound at all.
func Delivered(mfaType string) bool { return mfaType == SMS || mfaType == Email }

// OrgRequires2FA reports whether orgName is in the mandatory strong-2FA org
// list configured by EnvRequire2FAOrgs (defaulting to DefaultRequire2FAOrgs
// "admin,hanzo" when unset).
func OrgRequires2FA(orgName string) bool {
	want := strings.ToLower(strings.TrimSpace(orgName))
	if want == "" {
		return false
	}
	raw, ok := os.LookupEnv(EnvRequire2FAOrgs)
	if !ok {
		raw = DefaultRequire2FAOrgs
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.ToLower(strings.TrimSpace(part)) == want {
			return true
		}
	}
	return false
}

// PasskeyCount returns the number of registered WebAuthn passkeys for u.
func PasskeyCount(ctx context.Context, db orm.DB, u *schema.User) (int, error) {
	if u == nil || db == nil {
		return 0, nil
	}
	return orm.TypedQuery[schema.WebauthnCredential](db).
		Filter("User=", u.Owner+"/"+u.Name).Count(ctx)
}

// HasStrong reports whether u holds a strong 2FA factor (TOTP authenticator app
// or at least one registered WebAuthn passkey).
func HasStrong(ctx context.Context, db orm.DB, u *schema.User) (bool, error) {
	if u == nil {
		return false, nil
	}
	if Has(u, App) {
		return true, nil
	}
	n, err := PasskeyCount(ctx, db, u)
	return n > 0, err
}

// HasEnrolled2FA reports whether u holds an acceptable 2FA factor for mandatory
// 2FA orgs: TOTP authenticator app, WebAuthn passkey, or verified phone SMS
// (MfaPhoneEnabled with a phone number on file). Email OTP alone never
// satisfies mandatory 2FA.
func HasEnrolled2FA(ctx context.Context, db orm.DB, u *schema.User) (bool, error) {
	if u == nil {
		return false, nil
	}
	if Has(u, App) || (u.MfaPhoneEnabled && Destination(u, SMS) != "") {
		return true, nil
	}
	n, err := PasskeyCount(ctx, db, u)
	return n > 0, err
}

// StrongOnly reports whether u is governed by the mandatory 2FA org list
// (where email OTP alone cannot satisfy or bypass the second factor).
// Machine identities are excluded.
func StrongOnly(u *schema.User) bool {
	return u != nil && !u.Machine() && OrgRequires2FA(u.Owner)
}

// Mandatory reports whether u is subject to mandatory 2FA — either via
// EnvRequire2FAOrgs ("admin,hanzo" by default) or an Organization/User MfaItem
// with rule == "Required". Machine identities (service accounts, applications)
// are never subject to human 2FA.
func Mandatory(org *schema.Organization, u *schema.User) bool {
	if u == nil || u.Machine() {
		return false
	}
	if OrgRequires2FA(u.Owner) {
		return true
	}
	for _, item := range effectiveItems(org, u) {
		if item != nil && strings.EqualFold(item.Rule, "Required") {
			return true
		}
	}
	return false
}

// RequiredFactors returns the factor types u may enroll to satisfy missing
// mandatory 2FA requirements. An empty slice means u is compliant and does not
// need enrollment. Machine identities always return nil.
func RequiredFactors(ctx context.Context, db orm.DB, org *schema.Organization, u *schema.User) ([]string, error) {
	if u == nil || u.Machine() {
		return nil, nil
	}
	passkeysLoaded := false
	passkeys := 0
	hasPasskey := func() (bool, error) {
		if !passkeysLoaded {
			n, err := PasskeyCount(ctx, db, u)
			if err != nil {
				return false, err
			}
			passkeys = n
			passkeysLoaded = true
		}
		return passkeys > 0, nil
	}
	hasStrong := func() (bool, error) {
		if Has(u, App) {
			return true, nil
		}
		return hasPasskey()
	}

	var missing []string
	addMissing := func(types ...string) {
		for _, t := range types {
			found := false
			for _, m := range missing {
				if m == t {
					found = true
					break
				}
			}
			if !found {
				missing = append(missing, t)
			}
		}
	}

	// Built-in / env-configured mandatory 2FA orgs (default: admin,hanzo) apply
	// fail-closed regardless of org.MfaItems or u.MfaItems. TOTP, WebAuthn
	// passkey, or enabled SMS phone 2FA satisfies the policy; email alone does not.
	if OrgRequires2FA(u.Owner) {
		ok, err := hasStrong()
		if err != nil {
			return nil, err
		}
		if !ok && !(u.MfaPhoneEnabled && Destination(u, SMS) != "") {
			addMissing(App, WebAuthn)
			if Destination(u, SMS) != "" && !Hidden(org, u, SMS) {
				addMissing(SMS)
			}
		}
	}

	for _, item := range effectiveItems(org, u) {
		if item == nil || !strings.EqualFold(item.Rule, "Required") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Name)) {
		case Email:
			if !u.MfaEmailEnabled {
				addMissing(Email)
			}
		case SMS:
			if !u.MfaPhoneEnabled {
				// A strictly stronger factor (TOTP or WebAuthn passkey) satisfies
				// an SMS requirement so phone-less users can enroll TOTP/Passkey.
				ok, err := hasStrong()
				if err != nil {
					return nil, err
				}
				if !ok {
					if Destination(u, SMS) != "" {
						addMissing(SMS)
					}
					addMissing(App, WebAuthn)
				}
			}
		case WebAuthn:
			ok, err := hasPasskey()
			if err != nil {
				return nil, err
			}
			if !ok {
				addMissing(WebAuthn)
			}
		case App, "any", "2fa", "":
			ok, err := hasStrong()
			if err != nil {
				return nil, err
			}
			if !ok {
				addMissing(App, WebAuthn)
			}
		}
	}
	return missing, nil
}

// NeedsEnroll reports whether u is missing a mandatory 2FA factor.
func NeedsEnroll(ctx context.Context, db orm.DB, org *schema.Organization, u *schema.User) (bool, error) {
	missing, err := RequiredFactors(ctx, db, org, u)
	return len(missing) > 0, err
}

// CanRemovePasskey reports whether u remains compliant with mandatory 2FA if
// remainingPasskeys passkeys remain after a deletion.
func CanRemovePasskey(org *schema.Organization, u *schema.User, remainingPasskeys int) bool {
	if u == nil || u.Machine() || remainingPasskeys > 0 {
		return true
	}
	if OrgRequires2FA(u.Owner) && !Has(u, App) && !(u.MfaPhoneEnabled && Destination(u, SMS) != "") {
		return false
	}
	for _, item := range effectiveItems(org, u) {
		if item == nil || !strings.EqualFold(item.Rule, "Required") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Name)) {
		case WebAuthn:
			return false
		case SMS:
			if !u.MfaPhoneEnabled && !Has(u, App) {
				return false
			}
		case App, "any", "2fa", "":
			if !Has(u, App) {
				return false
			}
		}
	}
	return true
}

// RuleHidden is the MfaItems rule that stops a factor being offered, for a channel
// the organization does not currently deliver on.
const RuleHidden = "Hidden"

// Hidden reports whether the policy that governs u hides mfaType. It decides what
// is offered, not what is held: the account keeps the factor, so removing the rule
// brings it back with nothing to enroll again.
func Hidden(org *schema.Organization, u *schema.User, mfaType string) bool {
	for _, item := range effectiveItems(org, u) {
		if item != nil && strings.EqualFold(item.Rule, RuleHidden) &&
			strings.EqualFold(strings.TrimSpace(item.Name), mfaType) {
			return true
		}
	}
	return false
}

func effectiveItems(org *schema.Organization, u *schema.User) []*schema.MfaItem {
	if u != nil && len(u.MfaItems) > 0 {
		return u.MfaItems
	}
	if org != nil {
		return org.MfaItems
	}
	return nil
}

// Prompt reports whether the organization REQUIRES a factor the user has not
// enrolled yet — the sign-in must divert to enrollment before it can finish. The
// user's own MfaItems override the org's entirely when present (not merge: v1
// object/organization.go:770-792), so a per-user policy is a replacement.
func Prompt(org *schema.Organization, u *schema.User) bool {
	if u == nil || u.Machine() {
		return false
	}
	if OrgRequires2FA(u.Owner) && u.TotpSecret == "" {
		return true
	}
	for _, item := range effectiveItems(org, u) {
		if item == nil || !strings.EqualFold(item.Rule, "Required") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Name)) {
		case Email:
			if !u.MfaEmailEnabled {
				return true
			}
		case SMS:
			if !u.MfaPhoneEnabled {
				return true
			}
		case App, "any", "2fa", "":
			if u.TotpSecret == "" {
				return true
			}
		}
	}
	return false
}

// Props projects one factor of the user for a client, ALWAYS masked: Secret and
// RecoveryCodes are never populated (and are json:"-" besides). The login-gate
// verifier reads u.TotpSecret through [Step], so this projection has no unmasked mode to
// misuse.
func Props(u *schema.User, mfaType string) *schema.MfaProps {
	p := &schema.MfaProps{MfaType: mfaType}
	if u == nil {
		return p
	}
	switch mfaType {
	case SMS:
		p.Enabled = u.MfaPhoneEnabled
		if p.Enabled {
			p.CountryCode = u.CountryCode
		}
	case Email:
		p.Enabled = u.MfaEmailEnabled
	case App:
		p.Enabled = u.TotpSecret != ""
	}
	if !p.Enabled {
		return &schema.MfaProps{MfaType: mfaType}
	}
	p.IsPreferred = u.PreferredMfaType == mfaType
	return p
}

// AllProps projects every factor this package serves, masked, in v1's order.
func AllProps(u *schema.User) []*schema.MfaProps {
	all := make([]*schema.MfaProps, 0, len(Types))
	for _, t := range Types {
		all = append(all, Props(u, t))
	}
	return all
}

// Copy overwrites dst's multi-factor state with src's, and nothing else. It is the
// ONE declaration of which columns ARE multi-factor state, so every writer agrees
// on the set by construction: Save overlays a caller's factors onto the STORED row
// through this, which is what makes an MFA write column-scoped — the request's user
// value never reaches the store, so it cannot carry isAdmin along and self-promote.
func Copy(dst, src *schema.User) {
	if dst == nil || src == nil {
		return
	}
	dst.PreferredMfaType = src.PreferredMfaType
	dst.RecoveryCodes = src.RecoveryCodes
	dst.TotpSecret = src.TotpSecret
	// The per-user policy: which factors this account MUST hold. Prompt reads it in
	// preference to the organization's, so an update that leaves it behind does not
	// merely lose a setting — it turns a required second factor optional.
	dst.MfaItems = src.MfaItems
	dst.MfaPhoneEnabled = src.MfaPhoneEnabled
	dst.MfaEmailEnabled = src.MfaEmailEnabled
	dst.MfaRadiusEnabled = src.MfaRadiusEnabled
	dst.MfaRadiusUsername = src.MfaRadiusUsername
	dst.MfaRadiusProvider = src.MfaRadiusProvider
	dst.MfaPushEnabled = src.MfaPushEnabled
	dst.MfaPushReceiver = src.MfaPushReceiver
	dst.MfaPushProvider = src.MfaPushProvider
	dst.MfaRememberDeadline = src.MfaRememberDeadline
	dst.MfaRememberDigest = src.MfaRememberDigest
}

// Save writes u's multi-factor state — and ONLY that — onto its stored row. It is
// the single write point for every MFA mutation the login gate makes: spend a
// recovery code, remember a device. The scoping is what makes it safe: the row is
// loaded fresh and Copy overlays exactly the multi-factor columns, so an isAdmin,
// a balance, or a password digest arriving on an MFA request reaches nothing.
//
// The authenticator secret is written sealed. One that cannot be sealed refuses
// the write only when it differs from the stored one, so it never blocks a change
// to another factor. Recovery codes are written as given: hashing them is
// [Protect]'s, and this may run under the account's lock.
func Save(ctx context.Context, db orm.DB, u *schema.User) error {
	if u == nil {
		return errNoUser
	}
	_, unsealed := sealSecret(u)
	return db.RunInTransaction(ctx, func(tx orm.DB) error {
		stored, err := store.GetUserByName(ctx, tx, u.Owner, u.Name)
		if err != nil {
			return err
		}
		if stored == nil {
			return errNoUser
		}
		// Loaded again under its lock, so this writes over nothing newer.
		fresh, err := orm.GetForUpdate[schema.User](tx, stored.Key().Encode())
		if err != nil {
			return err
		}
		if unsealed != nil && u.TotpSecret != fresh.TotpSecret {
			return unsealed
		}
		Copy(fresh, u)
		return fresh.UpdateCtx(ctx)
	})
}
