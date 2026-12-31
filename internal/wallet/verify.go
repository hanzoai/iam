// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package wallet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	wc "lux.network/connect/go/walletconnect"

	"hanzo.ai/orm"

	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The chain-agnostic wallet-login core, decomplected from HTTP: the handler
// parses and resolves, this burns, verifies, and resolves the user. It takes no
// zip.Ctx, so it is directly unit-testable and "what the login does" stays
// separate from "how HTTP delivers it".

// ttl is how long a minted challenge stays valid (5 minutes, per EIP-4361 / CAIP-122).
const ttl = 5 * time.Minute

// statement is the human line the wallet renders in its signing prompt. It is
// part of the SIGNED message, so changing it changes what wallets display.
const statement = "Sign in to Hanzo. This request will not trigger a blockchain transaction or cost any gas."

// asks is what a challenge records of the application that asked for it.
func asks(app *schema.Application) string {
	if app == nil {
		return ""
	}
	return app.ClientId
}

// says is the statement a challenge asked for by app has the wallet show and sign. For
// one of the platform's applications, or none, it is [statement]. For any other it says
// where the signature signs in: the origin the application registered, never a name it
// gave itself, and the organization IAM knows it by. A wallet compares the message's
// domain with the page itself; this is what the person reads when both are IAM's.
func says(app *schema.Application) string {
	if !oidc.Foreign(app) {
		return statement
	}
	return fmt.Sprintf("Sign in to %s, an application of %q, and nowhere else. This request will not trigger a blockchain transaction or cost any gas.",
		home(app), app.Organization)
}

// home is the first web origin app registers, https before http, or its client id when it
// registers none.
func home(app *schema.Application) string {
	for _, scheme := range []string{"https", "http"} {
		for _, raw := range app.RedirectUris {
			if u, err := url.Parse(raw); err == nil && u.Scheme == scheme && u.Host != "" {
				return scheme + "://" + u.Host
			}
		}
	}
	return fmt.Sprintf("%q", app.ClientId)
}

// Policy failures. Each is a closed, non-probing message: none reveals whether
// an account exists, only what this caller may do.
var (
	errLinked    = errors.New("web3: this wallet is already linked to another account")
	errNoAccount = errors.New("web3: no account is linked to this wallet")
	errNoSignup  = errors.New("web3: the account does not exist and sign up is disabled")
	errForbidden = errors.New("web3: the user is forbidden to sign in")
	errDeleted   = errors.New("web3: the user has been deleted")
	errRouting   = errors.New("web3: missing application or organization")
	errMessage   = errors.New("web3: malformed login message")
	errDomain    = errors.New("web3: domain mismatch")
	errChain     = errors.New("web3: chain mismatch for this nonce")
	errAsked     = errors.New("web3: the challenge was asked for by another application")
	errStatement = errors.New("web3: the signed statement is not the one the challenge gave")

	// errEmailRequired is the refusal a wallet owes an address: every account holds
	// one a code proved, and a wallet is no exception. The request that proves the
	// wallet carries the address and the code sent to it (`email`, `code`), so the
	// page asks, and signs again, rather than signing in unconfirmed.
	errEmailRequired = errors.New("web3: an email address is required: send `email` and the `code` sent to it")
)

// Why an address was refused, each with its own stable code so the page can say
// what to fix: the address cannot hold an account (malformed or a throwaway
// domain), or the code does not prove it. An address another account holds is
// answered as the second — the wrong-code words, as PUT /v1/iam/address answers it —
// so a caller with a throwaway key learns nothing about who holds an address.
const (
	CodeEmailInvalid = "email_invalid"
	CodeEmailCode    = "email_code_invalid"
)

var errCode = &emailError{CodeEmailCode, "the code is incorrect or has expired"}

type emailError struct{ code, msg string }

func (e *emailError) Error() string { return "web3: " + e.msg }

// login is everything the core needs to verify a proof and resolve it to a user.
// The proof itself IS the SDK's own value — the seven attacker-controlled fields
// are never re-declared here, so Go and TypeScript verify the identical value.
type login struct {
	// Domain is what site() names for this request: the page's origin when the
	// application registers it, else Host. Host is the header-immune c.Host() the
	// request arrived on (X-Forwarded-Host is ignored). The burned challenge must
	// name one of the two. Host stays acceptable beside a registered Origin
	// because a browser sends no Origin on a same-origin GET, so a page that
	// reaches IAM through its own host mints a Host-bound challenge and redeems it
	// with a POST that does carry Origin.
	Domain string
	Host   string
	Proof  wc.Proof
	Method string // "signup" (default) | "login"
	// Since is when this request began (sessions.Since): a session read then binds
	// nothing to an account that voided it after (store.Hold).
	Since int64

	App *schema.Application
	Org *schema.Organization

	// Session is a caller who is already authenticated AND same-site — the one
	// branch carrying ambient authority. nil when anonymous or cross-site.
	Session *schema.User

	// Email is the address this proof registers, and Code the one-time code IAM sent
	// to it (POST /v1/iam/verification-codes). A first-seen wallet creates an account
	// only with both, and a wallet-only account signs in only once it holds one.
	Email string
	Code  string

	// Client is who is asking (httpx.Client), and Cap the bound on the accounts
	// it may create. Neither is read unless this proof would create one.
	Client netip.Addr
	Cap    Cap
}

// supported reports whether a chain family is one this build knows. Per-chain
// verifier readiness is a separate gate; an unverifiable chain fails closed in
// VerifyProof.
//
// It reads schema.WalletChains — the SAME list the login descriptor advertises
// from — so a screen can never offer a chain these endpoints refuse. The names
// are pinned against the luxwallet constants by TestWalletChainsMatchSDK.
func supported(chain wc.Chain) bool {
	for _, name := range schema.WalletChains() {
		if wc.Chain(name) == chain {
			return true
		}
	}
	return false
}

// verify is the one server-side entry point for wallet login. It fails closed at
// every step, and the ORDER is the security property:
//
//  1. Parse the SIGNED message and read the nonce FROM IT — never from the
//     request body, or a forged body could desync the nonce from the signature.
//  2. BURN the nonce atomically, BEFORE any crypto, so a captured proof can
//     never be replayed even when verification would succeed.
//  3. Re-check the burned row: the nonce is pinned to the application that asked
//     for it, the site it was minted for (site) and the chain it was minted for,
//     and the message says what the challenge had it say (says).
//  4. VerifyProof — address binding, domain, nonce, time window, and the
//     per-chain cryptographic check, all in the shared SDK.
//  5. Resolve (chain, VERIFIED address) -> wallet -> user. Identity is the
//     verified address, never the client-claimed one.
func verify(ctx context.Context, db orm.DB, in login, now time.Time) (signin, error) {
	if in.App == nil || in.Org == nil {
		return signin{}, errRouting
	}
	if !supported(in.Proof.Chain) {
		return signin{}, fmt.Errorf("web3: unsupported chain: %s", in.Proof.Chain)
	}

	// 1. The nonce comes from the SIGNED message.
	parsed, err := wc.ParseSiwxMessage(in.Proof.Message)
	if err != nil {
		return signin{}, errMessage
	}
	nonce := parsed.Nonce

	// 2. Burn first — before crypto.
	ch, err := burn(ctx, db, nonce, now)
	if err != nil {
		return signin{}, err
	}

	// 3. The challenge pins the application, the site and the chain. One asked for
	// through somebody's application signs in there: it may name IAM's own site, and
	// would otherwise pass for one that IAM's own page asked for.
	if ch.Application != asks(in.App) && (ch.Application != "" || oidc.Foreign(in.App)) {
		return signin{}, errAsked
	}
	// What the person read is part of what they signed. A caller that writes its own
	// message for one of the platform's may leave the line out, and never change it.
	switch said := parsed.Statement; {
	case said == nil && !oidc.Foreign(in.App):
	case said == nil || *said != says(in.App):
		return signin{}, errStatement
	}
	if ch.Domain != in.Domain && ch.Domain != in.Host {
		return signin{}, errDomain
	}
	// Without this the chain label is decorative: a nonce minted for chain A
	// could be redeemed with a valid chain-B proof, making the signed "sign in
	// with your X account" statement meaningless.
	if ch.Chain != "" && ch.Chain != string(in.Proof.Chain) {
		return signin{}, errChain
	}

	// 4. Cryptographic verification, in the SAME SDK the TypeScript client runs.
	// Expect the domain from the BURNED ROW, not the request.
	res := wc.VerifyProof(in.Proof, wc.Expectation{
		Domain:    ch.Domain,
		Nonce:     nonce,
		ClockSkew: wc.DefaultClockSkew,
		Now:       now,
	})
	if !res.OK {
		// res.Reason is a stable machine code (bad-signature, expired, …).
		return signin{}, &verifyError{reason: res.Reason}
	}

	// 5. Identity is the VERIFIED address, canonicalized.
	address := canonical(in.Proof.Chain, res.Address)
	return resolve(ctx, db, in, address, now)
}

// resolve turns a verified (chain, address) into the user it signs in as:
// an existing link logs that user in; no link + a same-site session links the
// wallet to that identity; no link + signup logs a fresh wallet user in, as the
// Cap allows. Only the last two BIND, and only those report a bound wallet.
func resolve(ctx context.Context, db orm.DB, in login, address string, now time.Time) (signin, error) {
	chain := string(in.Proof.Chain)

	// The wallet lookup is scoped to the application's organization — the accounts
	// that live there or registered there — a resolved server value, never a
	// request parameter.
	w, err := link(ctx, db, in.App.Organization, chain, address)
	if err != nil {
		return signin{}, err
	}
	var user *schema.User
	var bound *schema.Wallet
	if w != nil {
		if user, err = store.GetUserByName(ctx, db, w.Owner, w.User); err != nil {
			return signin{}, err
		}
		// A dangling link (the user was deleted under it) is treated as
		// not-linked so the signup/login policy below decides, rather than 500.
	}

	// A creation is vetted and its code CHECKED before the transaction opens, on the
	// store itself: a wrong guess is counted there and stays counted. Inside the
	// transaction a miss would be rolled back with it, and the bound on guesses
	// would never bind. The code is spent inside, with the account.
	creating := user == nil && in.Session == nil && in.Method != "login" &&
		in.App.EnableSignUp && oidc.Registers(in.App, in.App.Organization)
	var email string
	if creating {
		var err error
		if email, err = vet(ctx, db, in, nil); err != nil {
			return signin{}, err
		}
		if err := checked(ctx, db, in, email, now); err != nil {
			return signin{}, err
		}
	}

	if user == nil {
		if err := db.RunInTransaction(ctx, func(tx orm.DB) error {
			user, bound = nil, nil // a run again starts from nothing
			if in.Session != nil {
				if err := store.Hold(ctx, tx, in.Session.Owner+"/"+in.Session.Name, in.Since); err != nil {
					return err
				}
			}
			// If a concurrent verify for the SAME wallet and application org just
			// committed its link while we waited for the transaction lock, resolve
			// idempotently to that identity instead of failing with errLinked or
			// creating a second org.
			mine, err := link(ctx, tx, in.App.Organization, chain, address)
			if err != nil {
				return err
			}
			if mine != nil {
				u, err := store.GetUserByName(ctx, tx, mine.Owner, mine.User)
				if err != nil {
					return err
				}
				if u != nil && (in.Session == nil || (in.Session.Owner == u.Owner && in.Session.Name == u.Name)) {
					user = u
					return nil
				}
			}

			// One wallet, one identity — globally. orm has no UNIQUE constraint,
			// so this probe and the bind below MUST share one transaction or a
			// concurrent double-link slips through. It runs BEFORE provisioning
			// so a wallet linked elsewhere can never leave an orphan user row.
			other, err := anywhere(ctx, tx, chain, address)
			if err != nil {
				return err
			}
			if other != nil {
				return errLinked
			}
			switch {
			case in.Session != nil:
				// Link a new wallet to an existing identity. We NEVER link by
				// address alone across identities — that would let a wallet
				// hijack a social/password account.
				user = in.Session
			case in.Method == "login":
				return errNoAccount
			case !in.App.EnableSignUp || !oidc.Registers(in.App, in.App.Organization):
				// The SAME rule the password and provider doors keep (oidc.Registers):
				// never a reserved org — an application row owned by a reserved org
				// (admin/built-in/service) with EnableSignUp set would otherwise let
				// an unauthenticated, wallet-signed POST mint a user under a platform
				// org, and a user under "admin" IS a SuperAdmin — and never the org
				// of a shared application that founds nothing, whose org is the
				// operator's. Folded into the EXISTING case, not a new one, so the
				// refusal stays byte-identical to "signup is off here" and a prober
				// cannot distinguish the two (no authority oracle).
				return errNoSignup
			default:
				// A creation. Its address was vetted and its code checked above, before
				// the Cap is asked and before anything is written, so a request without
				// one, with a throwaway domain or with a wrong code costs nothing.
				// The Cap is asked next and the ledger row is written with the account:
				// a refused one writes nothing.
				if err := admit(ctx, tx, in.Cap, in.Client, now); err != nil {
					return err
				}
				// The code is spent last, with the account, so a refused creation does
				// not cost it.
				if err := prove(ctx, tx, in, email, now); err != nil {
					return err
				}
				if user, err = provision(ctx, tx, in, address, email, now); err != nil {
					return err
				}
				if err := file(ctx, tx, in, user); err != nil {
					return err
				}
			}
			fresh := &schema.Wallet{
				Owner:       user.Owner,
				User:        user.Name,
				Chain:       chain,
				Address:     address,
				Scheme:      string(in.Proof.Scheme),
				PublicKey:   in.Proof.PublicKey,
				CreatedTime: stamp(now),
			}
			if err := bind(ctx, tx, fresh); err != nil {
				return err
			}
			// Set only on the committed path: the transaction returns nil here,
			// so a later failure inside it cannot leave a link reported that was
			// rolled back.
			bound = fresh
			return nil
		}); err != nil {
			return signin{}, err
		}
	}

	if user.IsForbidden {
		return signin{}, errForbidden
	}
	if user.IsDeleted {
		return signin{}, errDeleted
	}
	// An account that signs in with a wallet alone is unconfirmed, and usable only
	// once it holds an address a code proved. The wallet is already proven, so the
	// address rides this request and no second credential exists.
	need, err := oidc.NeedsEmail(ctx, db, user)
	if err != nil {
		return signin{}, err
	}
	if need {
		if user, err = confirm(ctx, db, in, user, now); err != nil {
			return signin{}, err
		}
	}
	return signin{user: user, bound: bound}, nil
}

// vet judges the address a wallet registers, and writes nothing. It is required;
// it must be able to hold an account (schema.ValidateEmail: well formed, not a
// disposable, anonymous or throwaway domain); and no account other than self may
// hold it, in the application's org or among the accounts that org registered.
func vet(ctx context.Context, db orm.DB, in login, self *schema.User) (string, error) {
	email := store.NormalizeEmail(in.Email)
	if email == "" || in.Code == "" {
		return "", errEmailRequired
	}
	if err := schema.ValidateEmail(email); err != nil {
		return "", &emailError{CodeEmailInvalid, err.Error()}
	}
	org := in.App.Organization
	held, err := store.GetUserByEmail(ctx, db, org, email)
	switch {
	case errors.Is(err, store.ErrEmailAmbiguous):
		return "", errCode
	case err != nil:
		return "", err
	case held != nil && !sameAccount(held, self):
		return "", errCode
	}
	held, err = store.GetSignupByEmail(ctx, db, org, email)
	switch {
	case errors.Is(err, store.ErrEmailAmbiguous):
		return "", errCode
	case err != nil:
		return "", err
	case held != nil && !sameAccount(held, self):
		return "", errCode
	}
	return email, nil
}

// sameAccount reports whether a and b are one account.
func sameAccount(a, b *schema.User) bool {
	return a != nil && b != nil && a.Owner == b.Owner && a.Name == b.Name
}

// checked asks whether the code proves email, spending nothing, on the store
// itself and outside any transaction: a wrong guess counts against the code and
// stays counted (otp.Check), which a miss inside a transaction that then rolls back
// would not.
func checked(ctx context.Context, db orm.DB, in login, email string, now time.Time) error {
	ok, err := otp.Check(ctx, db, oidc.CodePurpose(in.App), in.App.Organization, email, in.Code, now)
	if err != nil {
		return err
	}
	if !ok {
		return errCode
	}
	return nil
}

// prove spends the code IAM sent to email: whoever holds it holds the address.
func prove(ctx context.Context, db orm.DB, in login, email string, now time.Time) error {
	ok, err := otp.Prove(ctx, db, oidc.CodePurpose(in.App), in.App.Organization, email, in.Code, now)
	if err != nil {
		return err
	}
	if !ok {
		return errCode
	}
	return nil
}

// confirm gives an unconfirmed wallet account the address this request proves, and
// answers errEmailRequired when it carries none. The row is written with the code
// spent and the act recorded, in one transaction. It writes an address only where
// none is PROVEN: an account that confirmed meanwhile keeps the address it has.
func confirm(ctx context.Context, db orm.DB, in login, user *schema.User, now time.Time) (*schema.User, error) {
	email, err := vet(ctx, db, in, user)
	if err != nil {
		return nil, err
	}
	if err := checked(ctx, db, in, email, now); err != nil {
		return nil, err
	}
	var out *schema.User
	err = db.RunInTransaction(ctx, func(tx orm.DB) error {
		if err := store.Hold(ctx, tx, user.Owner+"/"+user.Name, in.Since); err != nil {
			return err
		}
		u, err := store.GetUserByName(ctx, tx, user.Owner, user.Name)
		if err != nil || u == nil {
			return errors.Join(err, errNoAccount)
		}
		if u.Email != "" && u.EmailVerified {
			out = u // confirmed since this request began; its address stands
			return nil
		}
		if err := prove(ctx, tx, in, email, now); err != nil {
			return err
		}
		u.Email, u.EmailVerified, u.UpdatedTime = email, true, stamp(now)
		if err := u.UpdateCtx(ctx); err != nil {
			return err
		}
		out = u
		// Recorded as PUT /v1/iam/address records an address added: which field and
		// which application, never the address or the code.
		object := `{"client":"` + in.App.ClientId + `","field":"email"}`
		return store.Append(ctx, tx, &schema.AuditLog{
			Owner:        u.Owner,
			Organization: u.Owner,
			User:         u.Owner + "/" + u.Name,
			Action:       schema.ActionAddress,
			Object:       object,
			Method:       "POST",
			RequestUri:   PathVerify,
			StatusCode:   200,
		})
	})
	return out, err
}

// signin is what a verified proof resolved to: the account it signs in as and,
// only when THIS proof created the binding, the wallet that was bound.
//
// The second field is here because LINKING is the event worth reacting to and
// signing in is not. A wallet already on file signs its holder in and changes
// nothing, so anything that records a link — the on-chain anchor — has to be
// able to tell the two apart, and asking "is there a row" afterwards cannot,
// because the row is there either way. It carries the wallet rather than a flag
// so the reader gets the CANONICAL address the verifier settled on, never the
// client-claimed spelling.
type signin struct {
	user  *schema.User
	bound *schema.Wallet
}

// provision creates a fresh user for a first-seen wallet, holding the address its
// signup proved. No password is set: the wallet and the address are how it signs in. At an
// application that founds each new account an org of its own, the wallet's gets
// one too, and the link is then bound where the account lives.
func provision(ctx context.Context, db orm.DB, in login, address, email string, now time.Time) (*schema.User, error) {
	// Machine-generated, checked against THE username rule AND checked against
	// pre-existing accounts in the registrar org so a password/email account
	// squatting `wallet_<chain>_<hash>` can NEVER capture or merge onto a
	// first-seen wallet sign-in.
	uname, err := allocateWalletUsername(ctx, db, in.App.Organization, name(in.Proof.Chain, address))
	if err != nil {
		return nil, err
	}
	u := orm.New[schema.User](db)
	u.Owner = in.App.Organization
	u.Name = uname
	u.Type = "normal-user"
	u.DisplayName = fmt.Sprintf("%s:%s", in.Proof.Chain, short(address))
	u.Avatar = in.Org.DefaultAvatar
	u.SignupApplication = in.App.Name
	// The address a code proved, vetted and spent before this row exists: a wallet
	// account is born confirmed or not at all.
	u.Email, u.EmailVerified = email, true
	u.CreatedTime = stamp(now)
	u.UpdatedTime = u.CreatedTime
	// Subject is the (owner,name) natural key, NOT a minted UUID — this bypasses the
	// canonical users.Create path, so it diverges from the "sub is always a UUID"
	// invariant (F-A1). It is NOT an impersonation vector: owner is the app's own org
	// and name is the deterministic wallet digest (see name()), both server-set with no
	// client input, and store.GetUserById fails closed on an empty/duplicate Id — an
	// Id="" row is resolved ONLY by its owner/name, never captured by a UUID subject.
	// Minting a UUID here would change the token sub for wallet re-login, so it is
	// deferred to a deliberate migration rather than folded into this security rework.
	u.SetId(u.Owner + "/" + u.Name)
	if err := u.CreateCtx(ctx); err != nil {
		return nil, err
	}
	return oidc.Charter(ctx, db, in.App, u)
}

// allocateWalletUsername returns base when unused in org (and among accounts
// registered in org), or the first unused `base_<n>` variant so a squatted
// password/email username never merges with a wallet identity.
func allocateWalletUsername(ctx context.Context, db orm.DB, org, base string) (string, error) {
	const maxAttempts = 32
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		candidate := base
		if attempt > 1 {
			candidate = base + "_" + strconv.Itoa(attempt)
		}
		uname, err := schema.Username(candidate)
		if err != nil {
			return "", err
		}
		if existing, err := store.GetUserByName(ctx, db, org, uname); err != nil {
			return "", err
		} else if existing != nil {
			continue
		}
		if _, held, err := store.SignupByName(ctx, db, org, uname); err != nil {
			return "", err
		} else if held > 0 {
			continue
		}
		return uname, nil
	}
	return "", errors.New("web3: could not allocate a unique wallet username")
}

// name is the bounded, stable, collision-resistant username of a wallet user.
// user.Name is the natural key (varchar(100) in v1), and a raw "<chain>_<address>"
// overflows it on long-address chains (a Cardano addr1 runs ~103 chars), so the
// address is digested. It is chain-qualified, so one address on two chains is
// two identities. The full address stays the source of truth on the wallet row.
func name(chain wc.Chain, address string) string {
	sum := sha256.Sum256([]byte(string(chain) + ":" + address))
	return fmt.Sprintf("wallet_%s_%s", chain, hex.EncodeToString(sum[:8]))
}

// short renders an address for display: 0x1234…cdef.
func short(a string) string {
	if len(a) <= 12 {
		return a
	}
	return a[:6] + "..." + a[len(a)-4:]
}

// canonical normalizes a VERIFIED address into the single form used as an
// identity key, so whitespace/case variants of one key resolve to one identity.
// The SDK's verifier accepts those variants (the crypto binding holds for all of
// them), so without this one key could mint N identities. EVM addresses are
// case-insensitive hex -> lowercase; base58/bech32/SS58 chains are
// case-SENSITIVE, so they are only trimmed.
func canonical(chain wc.Chain, address string) string {
	a := strings.TrimSpace(address)
	if chain == wc.ChainEVM {
		a = strings.ToLower(a)
	}
	return a
}

// stamp is the one timestamp format for v1-compatible string times.
func stamp(now time.Time) string { return now.UTC().Format(time.RFC3339) }
