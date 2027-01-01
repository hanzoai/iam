// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package otp is the one-time code: mint it, file it, deliver it, spend it. It is
// the whole life of a secret sent to an address in order to prove that somebody
// holds that address (RFC 4226's "OTP", not the TOTP an authenticator app derives
// — that secret never travels and lives in internal/mfa/factor).
//
// It is a LEAF: store + schema + cred, no authz, no oidc, no mfa. That is what
// lets every caller share ONE code surface — the native send endpoint, sign-in
// by emailed or texted code, enrolling a delivered second factor, and the
// second-factor challenge itself. They all file and find a code by the same key,
// by construction rather than by each one remembering the rule.
//
// The rule they used to get wrong is [Receiver]. A code was filed under the string
// somebody typed and looked up under the digits the account stores, so the correct
// code, delivered to the correct phone, was refused.
//
// There is no clock here. `now` is a parameter, like the login challenge's, so a
// test states the time rather than reaching into a package variable.
package otp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/cred"
	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The channels a code travels over — the VerificationRecord.Type vocabulary,
// verbatim from v1 (controllers/verification.go). "phone" is the channel; "sms" is
// the second FACTOR carried over it (internal/mfa/factor), and the two words are
// deliberately not merged: one names a transport, the other names a credential.
const (
	Email = "email"
	Phone = "phone"
)

// Channel names the transport an address is reached over, read off the ADDRESS by
// the same shape test [Receiver] keys on — so the channel a code is filed under and
// the channel it is carried over are one decision.
//
// Derived rather than passed in so that no caller has to carry a factor-to-channel
// table around: the address it already holds says which channel it is.
func Channel(dest string) string {
	if store.LooksLikePhone(dest) {
		return Phone
	}
	return Email
}

// Length is the OTP digit count (v1 getRandomCode(6)).
const Length = 6

// TTL bounds how long a sent code stays redeemable (v1's verificationCodeTimeout
// default, 10 minutes).
const TTL = schema.CodeTTL

// MaxAttempts bounds wrong guesses against ONE delivered code.
//
// Five, not one. Burning the code on the first miss is the strongest bound and the
// wrong trade: anyone who knows your address can post a wrong code while your real
// one is live and destroy it, so a one-attempt rule hands out a denial of service
// to any stranger. Five leaves a typo survivable and still cuts the search space
// from a million to five.
const MaxAttempts = 5

// Message is one code, worded and addressed, ready to carry.
//
// It is a message rather than a code because the WORDS are OTP policy and belong to
// the OTP. The text says how long the code lasts, and that number is [TTL] — one
// constant, read by the thing that expires the record and by the sentence that tells
// a person about it. A transport that composed its own sentence would be restating a
// policy it cannot see, and the two would drift the first time the TTL moved.
//
// So this side owns the content and the transport owns the wire. Channel is IAM's
// word ([Email] or [Phone]); translating it into whatever the carrier calls it
// happens at the transport, which is the only place that knows.
type Message struct {
	// Org is the tenant whose record this code was minted under — not a brand string
	// and not a default. A carrier resolves the sending account from the org's own
	// credential, so the wrong org reaches the wrong account and none cannot be
	// routed at all.
	Org string
	// Channel is [Email] or [Phone].
	Channel string
	// To is the address or number the code goes to.
	To string
	// Subject rides email only; an SMS has nowhere to put one.
	Subject string
	// Body is the text the person reads.
	Body string
	// HTML is the same message designed for an email client, sent with Body as its
	// plain-text alternative. Empty for an SMS and for every message worded as text
	// alone, which is then sent as Body.
	HTML string
	// Neutral is the code in words no org wrote. A carrier may send it from the
	// deployment's own account when Org holds none, under [NeutralSubject]. Empty
	// for every message that is not a verification code, which only Org's own
	// account may carry: its text is the org's.
	Neutral string
}

// NeutralSubject is the subject of a [Message.Neutral] sent as an email.
const NeutralSubject = "Your verification code"

// Sender carries one [Message]. It is the ONE seam between this package and the
// delivery service, and it holds the transport and nothing else — no wording, no
// provider, no credential.
type Sender interface {
	// Send delivers m. A non-nil error means the person did NOT receive it.
	Send(ctx context.Context, m Message) error
}

// message words one code for one person.
//
// It NAMES NO BRAND. One process answers for every white-label identity host, so a
// hardcoded name would be the wrong name on most of them; the identity a recipient
// sees is the org's own sending account, which the carrier resolves per tenant.
//
// The expiry is rendered from [TTL], so the sentence a person reads and the deadline
// the record is checked against are the same fact.
func message(org, channel, to, code string) Message {
	m := Message{
		Org:     org,
		Channel: channel,
		To:      to,
		Body: fmt.Sprintf("Your verification code is %s. It expires in %d minutes. "+
			"If you did not request it, ignore this message and do not share it with anyone.",
			code, int(TTL.Minutes())),
	}
	if channel == Email {
		m.Subject = NeutralSubject
	}
	return m
}

// sender is bound once at boot, before the server accepts a request, and read
// thereafter. nil means nothing can deliver.
var sender Sender

// BindSender installs the delivery transport. Call it at boot; a nil sender (or
// never calling this) leaves code sign-in correctly switched off everywhere.
func BindSender(s Sender) { sender = s }

// Deliver carries one message that is not a code — an invitation to an org —
// through the same bound transport the codes use. It answers [ErrNoDelivery] when
// nothing is bound, so a caller refuses honestly rather than reporting a send that
// could not happen.
func Deliver(ctx context.Context, m Message) error {
	if sender == nil {
		return ErrNoDelivery
	}
	return sender.Send(ctx, m)
}

// DeliveryConfigured reports whether a code this package mints can actually reach a
// person. It is the ONE authority for that question, read by the send endpoint AND
// by the login descriptor AND by the second-factor gate, so a screen can never
// offer a code the server cannot send — the same rule `offerable` applies to social
// buttons and `WalletChains` to wallet sign-in.
//
// It answers from the BOUND SENDER, not from configuration. Keying it on
// IAM_NOTIFY_ADDR instead was a trap I built and then measured: nothing else in
// this repo read that variable, so setting it would have restored the button and
// silenced the refusal below while still sending precisely nothing — the exact
// {status:"ok"} lie it was written to remove, re-armed. An address is a claim that
// delivery exists; a sender IS delivery. Bind one and this turns on by itself, with
// no second switch to remember.
func DeliveryConfigured() bool {
	return sender != nil
}

// ErrNoDelivery is the refusal when a code was minted and nothing can carry it.
// Distinguished from a transport failure because the caller's answer differs: one
// is a deployment that has no notify bound, the other is a send that went out and
// failed.
var ErrNoDelivery = errors.New("verification codes cannot be delivered: no notify service is configured")

// ErrTooSoon is the refusal when a live code for that address is younger than
// [ResendInterval]. Its own error because its answer is different in kind: nothing
// is wrong, the code is already on its way.
var ErrTooSoon = errors.New("a verification code was just sent; wait a moment before asking for another")

// ResendInterval is the minimum wait between two codes to one address. It is the
// smallest bound that makes a reissue a decision rather than a race: long enough
// that a double-click cannot strand the code already in flight, short enough that
// somebody who genuinely did not receive one is not stuck. The record's own Time
// carries it, so no counter is added anywhere.
const ResendInterval = 30 * time.Second

// Receiver is the ONE spelling a code is filed and found under.
//
// A phone number is punctuated differently everywhere it is typed — "+1 (415)
// 555-0134" and "+14155550134" are one address — so the digits are the key, on the
// send and on the check alike. An email is already canonical and is its own key.
//
// Filing and finding have to agree by CONSTRUCTION, not by whoever typed the number
// getting the punctuation right. They did not: a record written under a punctuated
// number was looked up under the account's stored digits, so the correct code,
// actually delivered to the correct phone, was refused — and the second factor over
// SMS could not be completed by anyone.
//
// Whether a destination IS a number is store.LooksLikePhone — the same shape test
// sign-in's identifier resolution asks, in the one place it is answered. Anything
// else is its own key, verbatim: NormalizePhone keeps only digits, so running it over
// an email address would leave nothing to match on, and over a username it would
// leave a different nothing.
func Receiver(dest string) string {
	dest = strings.TrimSpace(dest)
	if store.LooksLikePhone(dest) {
		return store.NormalizePhone(dest)
	}
	if strings.Contains(dest, "@") {
		return store.NormalizeEmail(dest)
	}
	return dest
}

// Issue mints a code for dest, files it under [Receiver] and delivers it. It is the
// whole act of getting a code to a person and it is the ONLY one — the native
// send endpoint and the second-factor challenge both call it, which is what makes
// the row a code is filed under and the row that verifies it the same row.
//
// user is the account the code is FOR. It is not metadata: [Consume] refuses a
// record minted for anybody else, so this is what makes the code a credential for
// one person rather than for whoever holds the address. A caller that cannot
// resolve an account (the signup gate, proving an address before any user exists)
// passes nil, and the record it files can prove an address but can sign nobody in.
//
// ONE LIVE CODE PER ADDRESS, and a deliberate act to replace it. Two issues left
// two redeemable records ordered by a UNIX SECOND, so a double-click made "the
// latest code" a coin flip — the code the person holds may be the one that no
// longer resolves, and a wrong guess is charged to whichever row won the tie.
// Anyone who knew an address could do that on purpose, unthrottled, and on SMS
// each attempt spent the org's own carrier budget. So a reissue inside
// [ResendInterval] is refused, and otherwise the outstanding code is retired
// before its replacement is filed: there is no tie left to break.
//
// Nothing is minted when nothing can carry it. The refusal is unchanged; what it
// no longer leaves behind is a code nobody can receive that a redeeming caller
// would still have to trust. A send that FAILS keeps its record, because that code
// may well have gone out.
//
// org is the tenant the message is sent AS. The record is filed in the org of the
// account it is for, which is where [Consume] reads it: an account founded into an
// org of its own is sent a code as its application's org, and filing the record
// there left a code the person held that nothing could spend.
//
// An email is the designed code mail ([verification]) from org's row; an org with
// no row is still sent it, naming nobody. A number is the plain [message].
func Issue(ctx context.Context, db orm.DB, org, dest, remoteAddr string, user *schema.User, now time.Time) error {
	return IssueFor(ctx, db, PurposeCode, org, dest, remoteAddr, user, now)
}

// IssueFor is [Issue] for one purpose: the code spends for that and nothing else.
func IssueFor(ctx context.Context, db orm.DB, purpose, org, dest, remoteAddr string, user *schema.User, now time.Time) error {
	return issue(ctx, db, purpose, org, dest, remoteAddr, user, now, func(channel, to, code string) (Message, error) {
		if channel != Email {
			return message(org, channel, to, code), nil
		}
		row, err := store.GetOrganizationByName(ctx, db, org)
		if err != nil || row == nil {
			row = &schema.Organization{Name: org}
		}
		return verification(row, to, code)
	})
}

// IssueLink is [Issue] for a sign-in that can carry a link: an email to dest is
// the designed sign-in mail ([signin]), from org as its reader knows it, with the
// link and the code. link is a URI the caller has matched to the application, with
// no fragment; the mail appends one naming the address and the code. An email
// with an empty link is the code mail ([verification]), and a destination that is
// not an email is the plain [message].
func IssueLink(ctx context.Context, db orm.DB, purpose string, org *schema.Organization, dest, remoteAddr string, user *schema.User, now time.Time, link string) error {
	return issue(ctx, db, purpose, org.Name, dest, remoteAddr, user, now, func(channel, to, code string) (Message, error) {
		switch {
		case channel != Email:
			return message(org.Name, channel, to, code), nil
		case link == "":
			return verification(org, to, code)
		}
		return signin(org, to, code, link)
	})
}

// The purposes a code is minted for (schema.VerificationRecord.Purpose). A code
// spends only for its own: a sign-in code does not join an org, and a join code
// does not sign anyone in, reset a password, or prove an address at signup.
const (
	// PurposeCode is the general code: sign-in, a password reset, a signup's proof
	// of address, a second factor. Only IAM's own page and the platform's applications
	// are sent one.
	PurposeCode = ""
	// PurposeJoin proves an address for joining an org through an invitation
	// pinned to it. IAM mints it itself, for the signed-in account, to that
	// account's own address.
	PurposeJoin = "join"
	// PurposeApp begins the purpose of a code asked for through an application that is
	// not one of the platform's, which its client id completes: it signs its reader in
	// there, and is no general code. The page that asked may be its owner's.
	PurposeApp = "app:"
	// PurposeReset sets a new password on the account it was sent to, and signs nobody
	// in.
	PurposeReset = "reset"
)

// IssueReset sends user the code that sets a new password on their account and does
// nothing else (PurposeReset), as the mail of org. It says so: a person asked for a code
// by a page that means to sign them in is not to read this one out to it.
func IssueReset(ctx context.Context, db orm.DB, org *schema.Organization, dest, remoteAddr string, user *schema.User, now time.Time) error {
	return issue(ctx, db, PurposeReset, org.Name, dest, remoteAddr, user, now, func(channel, to, code string) (Message, error) {
		m := Message{Org: org.Name, Channel: channel, To: to,
			Body: fmt.Sprintf("Your code to set a new password is %s. It expires in %d minutes. "+
				"Enter it only where you asked to reset your password. "+
				"If you did not, ignore this message and do not share it with anyone.",
				code, int(TTL.Minutes()))}
		m.Neutral = m.Body
		if channel != Email {
			return m, nil
		}
		return reset(org, m, code)
	})
}

// IssueJoin sends user a code, to the address on their own account, that proves
// the address for joining the org named joining — and for nothing else
// (PurposeJoin). sender is the org whose account sends it. The message says what
// the code is for and that it signs nobody in, so a join code read later is not
// mistaken for a sign-in code.
func IssueJoin(ctx context.Context, db orm.DB, sender, joining string, user *schema.User, now time.Time) error {
	if user == nil {
		return errors.New("otp: a join code is sent to an account")
	}
	return issue(ctx, db, PurposeJoin, sender, user.Email, "", user, now, func(channel, to, code string) (Message, error) {
		return Message{
			Org:     sender,
			Channel: channel,
			To:      to,
			Subject: "Your code to join an organization",
			Body: fmt.Sprintf("Your code to join %s is %s. It expires in %d minutes. "+
				"It only confirms this email address for joining; it does not sign anyone in. "+
				"If you did not ask to join, ignore this message and do not share the code.",
				joining, code, int(TTL.Minutes())),
		}, nil
	})
}

// issue is the one path a code is minted by. The resend interval and the
// replacement of an outstanding code both apply within the purpose, so a join code
// neither waits on nor cancels a sign-in code. word composes the message from the
// channel and address the record was filed with.
func issue(ctx context.Context, db orm.DB, purpose, org, dest, remoteAddr string, user *schema.User, now time.Time, word func(channel, to, code string) (Message, error)) error {
	if sender == nil {
		return ErrNoDelivery
	}
	owner := org
	if user != nil {
		owner = user.Owner
	}
	receiver := Receiver(dest)
	key, err := digestKey(ctx, db)
	if err != nil {
		return err
	}
	code, err := generate(Length)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	rec := &schema.VerificationRecord{
		Owner:       owner,
		Name:        id,
		CreatedTime: now.UTC().Format(time.RFC3339),
		RemoteAddr:  remoteAddr,
		Type:        Channel(dest),
		Receiver:    receiver,
		Provider:    "demo",
		Purpose:     purpose,
		Time:        now.Unix(),
		IsUsed:      false,
	}
	if user != nil {
		rec.User = user.Owner + "/" + user.Name
	}
	rec.Digest = digest(key, rec, code)
	if err := replace(ctx, db, rec, user, now); err != nil {
		return err
	}
	// The persisted row is read back for the channel and the address: the code that
	// was filed and the code that goes out must be one channel and one address, so
	// they read the one place those were decided. The normalized number is also the
	// E.164-shaped one a carrier wants.
	m, err := word(rec.Type, rec.Receiver, code)
	if err != nil {
		return err
	}
	if purpose != PurposeJoin && m.Neutral == "" {
		m.Neutral = message(org, rec.Type, rec.Receiver, code).Body
	}
	if err := sender.Send(ctx, m); err != nil {
		// Nobody holds this code. Retired, it neither reads as sent nor makes the
		// next request wait for it.
		return errors.Join(err, retire(ctx, db, rec))
	}
	return nil
}

// replace stores rec in place of the outstanding code, unless one went out inside
// [ResendInterval]. The check and the write happen under one lock, so requests made
// together send one code between them.
func replace(ctx context.Context, db orm.DB, rec *schema.VerificationRecord, user *schema.User, now time.Time) error {
	soon := false
	err := db.RunInTransaction(ctx, func(tx orm.DB) error {
		soon = false
		if err := lock(ctx, tx, rec.Owner, user); err != nil {
			return err
		}
		wait, err := pause(ctx, tx, rec.Owner, rec.Receiver, rec.Purpose, now)
		if err != nil {
			return err
		}
		if wait > 0 {
			soon = true
			return nil
		}
		outstanding, err := store.GetLatestVerificationRecordFor(ctx, tx, rec.Owner, rec.Receiver, rec.Purpose)
		if err != nil {
			return err
		}
		if outstanding != nil {
			outstanding.IsUsed = true
			if err := outstanding.UpdateCtx(ctx); err != nil {
				return err
			}
		}
		return store.AddVerificationRecord(ctx, tx, rec)
	})
	if err == nil && soon {
		return ErrTooSoon
	}
	if err == nil {
		store.Reap(ctx, db, "verifications", now)
	}
	return err
}

// lock serializes issuing: on the account a code is for, or on the organization
// when no account holds the address yet.
func lock(ctx context.Context, tx orm.DB, owner string, user *schema.User) error {
	if user != nil {
		_, err := store.LockUser(tx, user)
		return err
	}
	org, err := store.GetOrganizationByName(ctx, tx, owner)
	if err != nil || org == nil {
		return err
	}
	_, err = orm.GetForUpdate[schema.Organization](tx, org.Key().Encode())
	return err
}

// pause is how long until another code may go to receiver. A code spent by wrong
// guesses still counts, so guessing does not buy a fresh message; one its owner
// entered, or one that never went out, does not.
func pause(ctx context.Context, db orm.DB, owner, receiver, purpose string, now time.Time) (time.Duration, error) {
	recs, err := store.RecentVerificationRecords(ctx, db, owner, receiver, purpose, now.Add(-ResendInterval).Unix())
	if err != nil {
		return 0, err
	}
	var wait time.Duration
	for _, rec := range recs {
		if rec.IsUsed && rec.Attempts < MaxAttempts {
			continue
		}
		if left := ResendInterval - now.Sub(time.Unix(rec.Time, 0)); left > wait {
			wait = left
		}
	}
	return wait, nil
}

// retire spends a filed code that never reached anyone.
func retire(ctx context.Context, db orm.DB, rec *schema.VerificationRecord) error {
	filed, err := store.GetLatestVerificationRecordFor(ctx, db, rec.Owner, rec.Receiver, rec.Purpose)
	if err != nil || filed == nil || filed.Name != rec.Name {
		return err
	}
	filed.IsUsed = true
	return filed.UpdateCtx(ctx)
}

// Outstanding reports whether a sign-in code is out to dest for an account of owner
// and can still be entered, and how long until another may be asked for.
func Outstanding(ctx context.Context, db orm.DB, purpose, owner, dest string, now time.Time) (sent bool, retry time.Duration) {
	receiver := Receiver(dest)
	retry, err := pause(ctx, db, owner, receiver, purpose, now)
	if err != nil {
		return false, 0
	}
	rec, err := store.GetLatestVerificationRecordFor(ctx, db, owner, receiver, purpose)
	if err != nil || rec == nil {
		return false, retry
	}
	return now.Sub(time.Unix(rec.Time, 0)) <= TTL, retry
}

// Consume verifies code against the latest live record for receiver and SPENDS the
// outcome — the check side for callers where the code IS the credential.
//
// Verifying and spending are one operation here on purpose: split across two
// calls, every caller would have to remember to spend, and the one that forgot
// would leave a replayable login credential lying in the table.
//
//   - a hit marks the record used, so the code is one-time
//   - a miss counts, and the count is what makes the code unguessable; at
//     [MaxAttempts] the record is spent so the run cannot continue
//
// The record must have been minted FOR user, in user's own organization. A code is
// delivered to an ADDRESS, and an address is not an identity: sign-in resolves an
// identifier NAME first, so org hanzo holding both `hanzo/z` (email z@hanzo.ai) and
// `hanzo/z@hanzo.ai` means the account a code was minted for and the account it
// signs in AS are two different rows. [Issue] has always stamped the account and
// nothing read it, so a code stood for whoever the request said it stood for. Every
// caller already holds the resolved user, so the binding costs nothing and tells no
// caller anything it did not know.
//
// The compare-and-spend is [spend]'s, under a row lock.
//
// Reports whether the code was accepted. A spent, expired, absent or wrongly-bound
// record is a plain false: the caller must not distinguish them, or it answers "that
// address has a code outstanding" to anyone who asks.
func Consume(ctx context.Context, db orm.DB, user *schema.User, receiver, code string, now time.Time) (bool, error) {
	return ConsumeFor(ctx, db, PurposeCode, user, receiver, code, now)
}

// ConsumeFor is [Consume] for one purpose: only a record minted for that purpose
// is looked at.
func ConsumeFor(ctx context.Context, db orm.DB, purpose string, user *schema.User, receiver, code string, now time.Time) (bool, error) {
	return checkUserCode(ctx, db, purpose, user, receiver, code, now, true)
}

// Verify reports whether code is the live code for receiver bound to user,
// WITHOUT spending it on a hit. A miss still counts toward [MaxAttempts] under
// the same row lock as [Consume]. Use this only when a validation step (such as
// password policy) must run before retiring the code with [Consume].
func Verify(ctx context.Context, db orm.DB, user *schema.User, receiver, code string, now time.Time) (bool, error) {
	return VerifyFor(ctx, db, PurposeCode, user, receiver, code, now)
}

// VerifyFor is [Verify] for one purpose: only a record minted for that purpose
// is looked at.
func VerifyFor(ctx context.Context, db orm.DB, purpose string, user *schema.User, receiver, code string, now time.Time) (bool, error) {
	return checkUserCode(ctx, db, purpose, user, receiver, code, now, false)
}

func checkUserCode(ctx context.Context, db orm.DB, purpose string, user *schema.User, receiver, code string, now time.Time, retire bool) (bool, error) {
	if user == nil {
		return false, nil
	}
	code = strings.TrimSpace(code)
	rec, err := live(ctx, db, user.Owner, receiver, purpose, code, now)
	if err != nil || rec == nil {
		return false, err
	}
	// The record names the account it was minted for, and only that account may spend
	// it. An unstamped record was filed for an address with no user — it proves the
	// address and is a credential for nobody.
	if rec.User == "" || rec.User != user.Owner+"/"+user.Name {
		return false, nil
	}
	return spend(ctx, db, rec, code, now, retire)
}

// Prove verifies code against the latest live record for receiver within owner and
// SPENDS it — the signup gate, where the code proves an ADDRESS before any account
// holds it.
//
// Only a record minted for no account proves anything here. A code minted FOR an
// account is that account's credential and proves nothing for anybody else. A
// miss counts exactly as it does in [Consume]: six digits are all that stand
// between a stranger and somebody else's address, so the guesses are bounded by
// the same [MaxAttempts].
func Prove(ctx context.Context, db orm.DB, purpose, owner, receiver, code string, now time.Time) (bool, error) {
	code = strings.TrimSpace(code)
	rec, err := live(ctx, db, owner, receiver, purpose, code, now)
	if err != nil || rec == nil || rec.User != "" {
		return false, err
	}
	return spend(ctx, db, rec, code, now, true)
}

// Check reports whether code is the live code for receiver within owner, filed
// for no account, WITHOUT spending it. A miss counts exactly as it does in
// [Prove]. It answers a caller that must learn whether an address has been
// proven before it asks the person for anything more; the act that follows
// spends the code with [Prove].
func Check(ctx context.Context, db orm.DB, purpose, owner, receiver, code string, now time.Time) (bool, error) {
	code = strings.TrimSpace(code)
	rec, err := live(ctx, db, owner, receiver, purpose, code, now)
	if err != nil || rec == nil || rec.User != "" {
		return false, err
	}
	return spend(ctx, db, rec, code, now, false)
}

// spend compares code against rec and accounts for the outcome, under a row lock:
// a hit marks the record used, a miss counts, and at [MaxAttempts] the record is
// spent so the run cannot continue.
//
// The compare-and-spend runs inside a GetForUpdate transaction, the same guard the
// login challenge's burn uses. Read → compare → bump → write left the attempt
// counter open to the lost-update class internal/users/lockout.go exists to close:
// measured, 16 concurrent wrong guesses advanced the count by 3, so the [MaxAttempts]
// bound — the whole reason six digits is strong enough to be a credential — was
// defeated by parallelism. Serializing it also closes the window in which two racing
// correct submissions both spend one code.
func spend(ctx context.Context, db orm.DB, rec *schema.VerificationRecord, code string, now time.Time, retire bool) (bool, error) {
	storageID := rec.Key().Encode()
	key, err := digestKey(ctx, db)
	if err != nil {
		return false, err
	}

	var accepted bool
	txErr := db.RunInTransaction(ctx, func(tx orm.DB) error {
		accepted = false // a run again starts from nothing
		fresh, err := orm.GetForUpdate[schema.VerificationRecord](tx, storageID)
		if err != nil {
			return err
		}
		// Re-checked under the lock, on the FRESH row: the record the query chose may
		// have been spent by a concurrent submission between the two reads.
		if fresh.IsUsed || now.Unix()-fresh.Time > int64(TTL/time.Second) {
			return nil
		}
		if fresh.Digest != "" && cred.ConstantTimeEqual(fresh.Digest, digest(key, fresh, code)) {
			if !retire {
				accepted = true
				return nil
			}
			fresh.IsUsed = true
			// The code was right, but a record that cannot be spent is a record that can
			// be replayed. The error aborts the transaction and leaves accepted false —
			// refuse rather than admit a credential we cannot retire.
			if err := fresh.UpdateCtx(ctx); err != nil {
				return err
			}
			accepted = true
			return nil
		}
		fresh.Attempts++
		if fresh.Attempts >= MaxAttempts {
			fresh.IsUsed = true
		}
		return fresh.UpdateCtx(ctx)
	})
	if txErr != nil {
		return false, txErr
	}
	return accepted, nil
}

// digestKey is the secret a filed code is digested under, derived from the
// platform signing cert's private key the way the session cookie's MAC key is
// (sessions.SessionKey): the same on every replica, nothing new to provision, and
// never in the store. Domain-separated, so it equals no other key derived from
// that cert. Without a signing key there is no digest, so no code is issued and
// none is accepted.
func digestKey(ctx context.Context, db orm.DB) ([]byte, error) {
	if key, err := keyring.DerivePlatformKey(ctx, "iam.otp.code.v1"); err == nil {
		return key, nil
	} else if !errors.Is(err, keyring.ErrNoKey) {
		return nil, err
	}
	cert, err := store.PlatformSigningCert(ctx, db)
	if err != nil {
		return nil, err
	}
	if cert == nil || cert.PrivateKey == "" {
		return nil, errors.New("otp: no platform signing key to digest a code under")
	}
	sum := sha256.Sum256([]byte("iam.otp.code.v1\x00" + cert.PrivateKey))
	return sum[:], nil
}

// digest is what a record holds in place of its code: an HMAC over the code and
// the record it belongs to. It is keyed because six digits are a million guesses,
// which makes a plain hash of one readable by anybody who can read the row. It
// covers the record's identity, account, purpose and address, so a digest copied
// to another record matches nothing there.
func digest(key []byte, rec *schema.VerificationRecord, code string) string {
	m := hmac.New(sha256.New, key)
	for _, part := range []string{rec.Owner, rec.Name, rec.User, rec.Purpose, rec.Receiver, code} {
		fmt.Fprintf(m, "%d:%s", len(part), part)
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// live resolves the newest unspent, unexpired record for receiver WITHIN owner,
// keyed the ONE way [Receiver] defines — so a caller that presents the number as a
// human typed it finds the row that was filed under its digits. A blank owner,
// receiver or code is nothing to look up; an expired record is nothing either, and
// all of them answer (nil, nil) so the caller cannot tell them apart.
//
// The owner scope is tenant isolation. An address is not unique across
// organizations — two orgs can each hold a user at alice@example.com — so unscoped
// this answered across every tenant at once: a newer foreign record won the
// ordering, and a person's own live code was not even the row the compare ran
// against.
func live(ctx context.Context, db orm.DB, owner, receiver, purpose, code string, now time.Time) (*schema.VerificationRecord, error) {
	if owner == "" || receiver == "" || code == "" {
		return nil, nil
	}
	rec, err := store.GetLatestVerificationRecordFor(ctx, db, owner, Receiver(receiver), purpose)
	if err != nil || rec == nil {
		return nil, err
	}
	if now.Unix()-rec.Time > int64(TTL/time.Second) {
		return nil, nil
	}
	return rec, nil
}

// generate returns an n-digit numeric code drawn from crypto/rand, uniformly (no
// modulo bias) and zero-padded to a fixed width.
func generate(n int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	k, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", n, k), nil
}

// newID is the opaque row name a record is filed under: 256 bits of crypto/rand,
// base64url. The record is addressed by it, never guessed at.
func newID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
