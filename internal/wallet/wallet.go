// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package wallet is native multi-chain wallet sign-in for IAM (HIP-0111):
// keyless CAIP-122 challenge/response over lux.network/connect/go —
// the SAME VerifyProof the TypeScript SDK runs, so Go and TS verify identically.
//
//	GET  /v1/iam/web3/nonce   -> mint a single-use CAIP-122 challenge
//	POST /v1/iam/web3/verify  -> verify a signed proof; THIS is the login
//
// Both are anonymous-reachable by construction: they precede any token, so
// they are registered on the public route group (before the Guard). Neither reads tenant data nor
// takes a state-changing action on a caller's behalf — the nonce writes only its
// own challenge row, and verify acts solely on a cryptographically-verified
// address.
//
// HTTP shell only. The auth logic (burn, verify, resolve) lives in verify.go so
// it stays unit-testable and decomplected from the transport.
package wallet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	wc "lux.network/connect/go/walletconnect"

	"hanzo.ai/iam/internal/authz"
	"hanzo.ai/iam/internal/did"
	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// The canonical wallet sign-in endpoints.
const (
	PathNonce  = "/v1/iam/web3/nonce"
	PathVerify = "/v1/iam/web3/verify"
)

//go:generate go run zap-proto.io/zip/cmd/zipdoc

// Route registers the wallet sign-in surface on the PUBLIC route group (before
// the authz Guard): a wallet holder has no token until this flow gives them one,
// so membership in the public group is what makes the two endpoints reachable
// without a bearer.
//
// The Cap on the accounts sign-up creates is read here, once, from the
// deployment's IAM_WALLET_CAP_* variables.
func Route(r *zip.Group, db orm.DB) {
	limit, err := capFrom(os.Getenv)
	if err != nil {
		log.Print(err)
	}
	r.Raw(http.MethodGet, PathNonce, nonce(db))
	r.Raw(http.MethodPost, PathVerify, check(db, limit))
}

// challenge is the LoginChallenge the client feeds to connector.signLogin().
// The field names mirror walletconnect.LoginChallenge so the JS passes it
// through unchanged, and the set is exact: renaming or dropping one desyncs the
// message the wallet SIGNS from the one the server PARSES, which reads as a
// universal bad-signature.
type challenge struct {
	Domain         string `json:"domain"`
	URI            string `json:"uri"`
	Statement      string `json:"statement,omitempty"`
	Nonce          string `json:"nonce"`
	IssuedAt       string `json:"issuedAt"`
	ExpirationTime string `json:"expirationTime,omitempty"`
	Version        string `json:"version"`
}

// nonce starts a wallet sign-in: it returns a one-time challenge for the wallet
// to sign. The challenge is good once and is tied to the site that asked for it,
// so a signature collected elsewhere cannot be replayed here. Pass your
// application's clientId, which the signature then signs in to and no other. From a
// page at one of its registered redirect origins the challenge names that page's
// site, which is what the wallet shows the person. Have the wallet sign the
// `statement` as it is: a changed one is refused.
func nonce(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		chain := wc.Chain(trim(c.Query("chain")))
		if !supported(chain) {
			return httpx.ErrCode(c, "web3: unsupported chain: "+string(chain), CodeUnsupportedChain)
		}
		address := c.Query("address")
		if len(address) > maxAddress {
			return httpx.ErrCode(c, "web3: oversized address", CodeInvalidRequest)
		}
		ctx := c.Context()
		app, err := store.GetApplicationByClientId(ctx, db, trim(c.Query("clientId")))
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeInvalidRequest)
		}
		domain, uri := site(c, app)
		if domain == "" {
			return httpx.ErrCode(c, "web3: empty domain", CodeInvalidRequest)
		}

		n, err := random()
		if err != nil {
			return httpx.ErrCode(c, err.Error(), CodeInvalidRequest)
		}
		now := time.Now().UTC()
		expire := now.Add(ttl)
		if err := mint(ctx, db, &schema.Challenge{
			Owner:       owner,
			Name:        n,
			Chain:       string(chain),
			Address:     canonical(chain, address),
			Application: asks(app),
			Domain:      domain,
			CreatedTime: stamp(now),
			ExpireTime:  stamp(expire),
		}); err != nil {
			return httpx.ErrCode(c, err.Error(), CodeInvalidRequest)
		}
		return httpx.Ok(c, challenge{
			Domain:         domain,
			URI:            uri,
			Statement:      says(app),
			Nonce:          n,
			IssuedAt:       stamp(now),
			ExpirationTime: stamp(expire),
			Version:        "1",
		})
	}
}

// proof is the POST body: a walletconnect SignedProof plus the routing the shell
// resolves and the authorize params the mint passes through.
type proof struct {
	Organization string         `json:"organization"`
	Application  string         `json:"application"`
	Method       string         `json:"method"` // "signup" (default) | "login"
	Chain        string         `json:"chain"`
	Scheme       string         `json:"scheme"`
	Address      string         `json:"address"`
	PublicKey    string         `json:"publicKey,omitempty"`
	Message      string         `json:"message"`
	Signature    string         `json:"signature"`
	Extra        map[string]any `json:"extra,omitempty"`

	// Authorize passthrough. Type defaults to "login" (the shape the login page
	// expects); Type="code" + the rest drives the PKCE authorize flow.
	Type                string `json:"type"`
	ClientId            string `json:"clientId"`
	RedirectUri         string `json:"redirectUri"`
	State               string `json:"state"`
	Scope               string `json:"scope"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"codeChallenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod"`
	Resource            string `json:"resource"`
	Prompt              string `json:"prompt"`
	LoginHint           string `json:"loginHint"`

	// Email and Code are the address this wallet registers and the one-time code IAM
	// sent to it (POST /v1/iam/verification-codes). Every account holds an address a
	// code proved: a first-seen wallet creates one only with both, and a wallet-only
	// account signs in only once it has supplied them.
	Email string `json:"email"`
	Code  string `json:"code"`
}

// Field bounds, enforced before any per-chain parser reaches the input. A real
// proof's message/signature/key are a few hundred bytes; a multi-MB field is the
// parser-bomb vector (a deeply-nested Cardano COSE blob can fatally overflow the
// Go stack — uncatchable by recover, taking the IdP down). The SDK carries its
// own looser caps; these are defense in depth, rejecting early and cheaply.
const (
	maxField   = 8 * 1024 // message / signature
	maxKey     = 1024     // publicKey
	maxAddress = 256
)

// check completes a wallet sign-in: it verifies the signed challenge and, if it
// holds, signs the wallet's owner in.
//
// This IS the login — it answers exactly as a password sign-in does, so the rest
// of your flow does not branch on how somebody arrived.
//
// A wallet no account holds yet creates one, and one address or one network
// creates only so many in a window, a day by default. Past that the answer is
// 429 with Retry-After and code wallet_signup_capped; data names the bound ("ip"
// or "subnet"), its limit, and its window in seconds. A wallet already on file
// is never counted.
//
// Every account holds an email address a code proved. A first-seen wallet creates
// one only when the same request carries `email` and the `code` IAM sent to it
// (POST /v1/iam/verification-codes); an account made by a wallet alone before that
// was required signs in only once it supplies them, and is the same account after.
// Without them the answer is 400 code email_required. A throwaway or malformed
// address is 400 email_invalid, one another account holds is email_taken, and a
// wrong code is email_code_invalid.
func check(db orm.DB, limit Cap) zip.Handler {
	return func(c *zip.Ctx) error {
		var f proof
		if err := c.Bind(&f); err != nil {
			return httpx.ErrCode(c, "invalid request body", CodeInvalidRequest)
		}
		adoptProofQuery(c, &f)
		if len(f.Signature) > maxField || len(f.Message) > maxField ||
			len(f.PublicKey) > maxKey || len(f.Address) > maxAddress {
			return httpx.ErrCode(c, "web3: oversized proof field", CodeInvalidRequest)
		}
		chain := wc.Chain(trim(f.Chain))
		if !supported(chain) {
			return httpx.ErrCode(c, "web3: unsupported chain: "+string(chain), CodeUnsupportedChain)
		}

		ctx := c.Context()
		app, err := oidc.ResolveApp(ctx, db, f.ClientId, f.Application)
		if err != nil {
			return verifyFail(c, err)
		}
		if app == nil {
			return httpx.ErrCode(c, "application not found", CodeInvalidRequest)
		}
		// A wallet signs a message for the page that asks, and a client that
		// registered itself chose which pages those are. Its people sign in with a
		// password or a provider.
		if app.Dynamic() {
			return httpx.ErrCode(c, "web3: this client signs in with a password or a provider", CodeInvalidRequest)
		}
		if oidc.Foreign(app) && f.Type != "code" {
			return httpx.ErrCode(c, "web3: "+oidc.OnlyCode, CodeInvalidRequest)
		}
		org, err := store.GetOrganizationByName(ctx, db, app.Organization)
		if err != nil {
			return verifyFail(c, err)
		}
		if org == nil {
			return httpx.ErrCode(c, "web3: organization not found", CodeInvalidRequest)
		}

		signed, err := session(c, db, app, f.Prompt)
		if err != nil {
			return httpx.Write(c, oidc.Unavailable()) // before the challenge is spent
		}

		// The same site() as the mint, re-derived here and re-checked against the
		// burned challenge, so a challenge redeems only where it could be minted.
		domain, _ := site(c, app)
		in, err := verify(ctx, db, login{
			Since:  sessions.Since(c.Fiber()),
			Domain: domain,
			Host:   trim(c.Host()),
			Proof: wc.Proof{
				Chain:     chain,
				Scheme:    wc.SignatureScheme(f.Scheme),
				Address:   f.Address,
				PublicKey: f.PublicKey,
				Message:   f.Message,
				Signature: f.Signature,
				Extra:     f.Extra,
			},
			Method:  f.Method,
			Email:   f.Email,
			Code:    f.Code,
			App:     app,
			Org:     org,
			Session: signed,
			Client:  httpx.Client(c.Header("CF-Connecting-IP"), c.Header("X-Forwarded-For")),
			Cap:     limit,
		}, time.Now().UTC())
		var refused *capped
		if errors.As(err, &refused) {
			return refuse(c, refused)
		}
		if err != nil {
			return verifyFail(c, err)
		}
		user := in.user

		// The multi-factor gate belongs HERE — after the wallet proves the
		// identity, before any session or code is minted. It is oidc's ONE gate,
		// called rather than copied: a wallet is attachable to any existing
		// identity, so a second factor a password login demands must not be
		// skippable by signing in with the wallet on the same account.
		//
		// Crucially, the gate reads the USER'S OWN organization (`user.Owner`),
		// matching internal/oidc/login.go (`afterFirstFactor`): a wallet account
		// founded into its own personal org (`wallet-evm-<hash>`) is governed by
		// its own org's policy, never by the registrar org (`hanzo`), so email is
		// never required unless the account's own organization policy requires it.
		userOrg := org
		if user.Owner != "" && user.Owner != app.Organization {
			userOrg, err = store.GetOrganizationByName(ctx, db, user.Owner)
			if err != nil {
				return verifyFail(c, err)
			}
		}
		// A signature given through an application that is not the platform's signs its
		// holder in to that application and no further, as a password or a code does
		// (oidc/through.go): whoever passed the signature on holds the answer.
		ours := !oidc.Foreign(app)
		if !ours {
			oidc.Through(c, app)
			owes, err := oidc.OwesSetup(ctx, db, user, userOrg)
			if err != nil {
				return verifyFail(c, err)
			}
			if owes {
				return httpx.ErrCode(c, oidc.ErrSetup, oidc.CodeLoginRequired)
			}
		}
		gated, err := oidc.Gate(c, db, user, userOrg, "")
		if err != nil {
			return verifyFail(c, err)
		}
		if gated {
			return nil
		}

		data, err := oidc.MintFor(ctx, db, app, user.Owner+"/"+user.Name, oidc.Mint{
			Type:                f.Type,
			RedirectUri:         f.RedirectUri,
			State:               f.State,
			Scope:               f.Scope,
			Nonce:               f.Nonce,
			CodeChallenge:       f.CodeChallenge,
			CodeChallengeMethod: f.CodeChallengeMethod,
			Resource:            f.Resource,
			Since:               sessions.Since(c.Fiber()),
		})
		if errors.Is(err, oidc.ErrUnrecorded) {
			return httpx.Write(c, oidc.Unavailable())
		}
		if err != nil {
			return verifyFail(c, err)
		}
		// The wallet holder is now signed in to the IDENTITY PROVIDER, so the IdP
		// remembers them — the same tail every interactive sign-in has. Without
		// it a bare wallet sign-in returned a user id and no session, and the portal
		// sent the person to a page whose bootstrap found nobody signed in and
		// bounced them back to the credential form.
		if ours {
			if err := sessions.Open(ctx, c.Fiber(), db, user.Owner, user.Name, app.Name, true); errors.Is(err, store.ErrVoided) {
				return verifyFail(c, err)
			}
		} else if err := store.RecordSignin(ctx, db, user.Owner, user.Name); err != nil {
			log.Printf("wallet: sign-in not stamped: %v", err)
		}

		// A NEW binding — and only a new one — is anchored. Signing in with a
		// wallet already on file changes nothing, so re-anchoring would add a
		// duplicate verification method to the document on every login. The
		// write runs in the background on its own context: the person is signed
		// in, and a chain that is slow or unreachable must not hold this
		// response open or fail it. A no-op unless a registry is configured.
		if in.bound != nil {
			if iss, err := oidc.Issuer(trim(c.Host())); err == nil {
				registry().Report(oidc.Subject(user), iss, in.bound.Chain, in.bound.Address)
			}
		}
		return httpx.Ok(c, data)
	}
}

// registry is the DID registry this deployment configured, resolved once. A
// deployment that named none gets a nil *did.Registry, whose methods are no-ops
// — which is why the link path above needs no branch on whether anchoring is
// switched on.
//
// A misconfiguration (a half-named registry, unreadable key material, an
// address that is not one) also yields nil, having said so once rather than on
// every link. It does not stop the service: IAM's job is issuing tokens, and it
// still does that correctly with the DID claim derived and nothing written.
var registry = sync.OnceValue(func() *did.Registry {
	r, err := did.FromEnv()
	if err != nil {
		log.Printf("did: registry disabled: %v", err)
		return nil
	}
	return r
})

// session resolves the authenticated caller, but ONLY on a same-site request.
//
// This is the sole branch of the flow carrying ambient authority (the caller's
// same-origin session cookie or bearer), and the only one that attaches a
// verified wallet to an EXISTING identity. A cross-site forged POST must not be
// able to attach an attacker's wallet to a victim's account, so a cross-site
// caller is treated as anonymous and falls through to the login/signup branches,
// which have no ambient authority to abuse. Likewise, an authorize request that
// explicitly asked for account selection or re-authentication (`select_account` /
// `login`) never auto-links an unlinked wallet onto the prior browser session.
func session(c *zip.Ctx, db orm.DB, app *schema.Application, prompt string) (*schema.User, error) {
	if !same(c) {
		return nil, nil
	}
	for _, tok := range strings.Fields(prompt) {
		if tok == "select_account" || tok == "login" {
			return nil, nil
		}
	}
	ctx := c.Context()
	sc, err := sessions.Writer(ctx, c.Fiber(), db)
	if err != nil && !errors.Is(err, sessions.ErrForgeable) {
		return nil, unread("session", err)
	}
	if sc != nil {
		if user, err := serving(ctx, db, app, sc.Owner, sc.Name); err != nil || user != nil {
			return user, err
		}
	}
	p, err := authz.Optional(c, db)
	if err != nil || p == nil || p.User == "" {
		return nil, err // unchecked; or anonymous, unverifiable, or a machine with no identity
	}
	return serving(ctx, db, app, p.Org, p.User)
}

// serving is the account owner/name when its session serves app, nil when it
// does not, and an error when the store could not say.
func serving(ctx context.Context, db orm.DB, app *schema.Application, owner, name string) (*schema.User, error) {
	user, err := store.GetUserByName(ctx, db, owner, name)
	if err != nil {
		return nil, unread("account", err)
	}
	ok, err := oidc.SessionServes(ctx, db, app, user)
	if err != nil {
		return nil, unread("registration", err)
	}
	if !ok {
		return nil, nil
	}
	return user, nil
}

// unread is the error of a read the store did not answer, or nil for an answer
// that there is no such row.
func unread(read string, err error) error {
	if err = oidc.Unanswered(read, err); oidc.IsUnanswered(err) {
		return err
	}
	return nil
}

// adoptProofQuery adopts OAuth2 / OIDC authorize parameters from the query string
// when omitted from the JSON body, mirroring internal/oidc adoptQuery so both
// `/v1/iam/login?...` and `/v1/iam/web3/verify?...` honor the forwarded request.
func adoptProofQuery(c *zip.Ctx, f *proof) {
	adopt := func(dst *string, keys ...string) {
		if *dst == "" {
			for _, k := range keys {
				if v := c.Query(k); v != "" {
					*dst = v
					return
				}
			}
		}
	}
	adopt(&f.Type, "type")
	if f.Type == "" && (c.Query("response_type") == "code" || c.Query("responseType") == "code") {
		f.Type = "code"
	}
	adopt(&f.ClientId, "client_id", "clientId")
	adopt(&f.RedirectUri, "redirect_uri", "redirectUri")
	adopt(&f.Scope, "scope")
	adopt(&f.State, "state")
	adopt(&f.Nonce, "nonce")
	adopt(&f.Resource, "resource")
	adopt(&f.CodeChallenge, "code_challenge", "codeChallenge")
	adopt(&f.CodeChallengeMethod, "code_challenge_method", "codeChallengeMethod")
	adopt(&f.Prompt, "prompt")
	adopt(&f.LoginHint, "login_hint", "loginHint")
}

// site is the domain and URI a wallet challenge names for this request, and the
// one rule both legs read: the nonce mints with it and verify expects it.
func site(c *zip.Ctx, app *schema.Application) (domain, uri string) {
	return oidc.WalletOrigin(trim(c.Host()), app, c.Header("Origin"))
}

// same reports whether the request is same-site: the Origin (else Referer) host
// equals the brand host the request arrived on.
//
// A request carrying NEITHER header is same-site: there is no browser
// cross-site context to abuse. A CSRF attack needs a browser, and browsers
// attach Origin to a cross-site POST; a native or server-side client sends
// neither, and refusing those would break wallet linking from them for no
// security gain. A malformed Origin/Referer, or one naming another host, is
// cross-site. Hosts compare case-insensitively (DNS is).
//
// The comparison target is the header-immune c.Host(), NOT a client header: an
// attacker who could also spoof X-Forwarded-Host to equal their forged Origin
// would otherwise pass this check cross-site. c.Host() is the true routed brand
// host, so a forged Origin can never match it.
func same(c *zip.Ctx) bool {
	src := c.Header("Origin")
	if src == "" {
		src = c.Header("Referer")
	}
	if src == "" {
		return true
	}
	if u, err := url.Parse(src); err == nil && u.Host != "" {
		return strings.EqualFold(u.Host, trim(c.Host()))
	}
	return false // malformed → fail closed (treat as cross-site)
}

// random returns a crypto-random 32-character nonce (128 bits, far above the
// CAIP-122 minimum of 8). It MUST be random, never time-derived: a per-second id
// both COLLIDES on the (owner, name) key when two logins land in the same second
// and is guessable, weakening the replay guard the single-use burn provides.
func random() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// trim is the one input-trim used across the shell.
func trim(s string) string { return strings.TrimSpace(s) }
