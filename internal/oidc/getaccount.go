// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0
package oidc

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// PathAccount (canonical.go) is the native account endpoint — what
// the hanzo.id portal's account page and the gateway admin-guard call.
//
// SECURITY CONTRACT. The gateway admin-guard derives the SuperAdmin predicate
// from the `owner` this returns — a caller is a SuperAdmin iff
// `data.owner == AdminOrg` (gateway/cmd/admin-guard). So the response
// shape MUST match v1 exactly — {status, sub, name, data:<user>, data2:<org>} —
// and every secret (password hash, access secret, TOTP, recovery codes) MUST be
// redacted. Anonymous callers get {status:"error"} (200, casibase convention),
// never a leak: the admin-guard reads status=="error" → not-admin, fail-closed.
// accountResponse mirrors v1's Response for the account read (the casibase envelope).
type accountResponse struct {
	Status string `json:"status"`
	Msg    string `json:"msg,omitempty"`
	Sub    string `json:"sub,omitempty"`
	Name   string `json:"name,omitempty"`
	Data   any    `json:"data,omitempty"`
	Data2  any    `json:"data2,omitempty"`
}

// getAccount returns the signed-in person's own account and the organization
// they belong to — what a console reads to draw the account menu.
//
// Passwords, API secrets and MFA material are stripped. It answers for a session
// cookie or a bearer token alike.
func getAccount(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()

		owner, name, err := readerOf(ctx, c, db)
		if IsUnanswered(err) {
			return httpx.Write(c, Unavailable())
		}
		if err != nil {
			return c.JSON(200, accountResponse{Status: "error", Msg: err.Error()})
		}
		env, status := accountEnvelopeFor(ctx, db, owner, name)
		if status == http.StatusInternalServerError {
			return httpx.Write(c, Unavailable()) // only a failed read answers 500
		}
		return c.JSON(status, env)
	}
}

// PathAccounts is the list of people signed in on the calling browser.
const PathAccounts = "/v1/iam/accounts"

// browserAccount is what the account chooser shows for one person: enough to
// recognise them and to name them in a login_hint, nothing more.
type browserAccount struct {
	Sub         string `json:"sub"`
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
	Avatar      string `json:"avatar,omitempty"`
}

// getAccounts returns the people signed in on this browser, the most recent
// sign-in first — what the sign-in page lists when an application asks the person
// to choose an account.
//
// It reads the session cookie and nothing else, so it only ever answers the
// browser holding the sessions. An account forbidden or deleted since it signed
// in is left out. A browser with nobody signed in gets an empty list.
func getAccounts(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		c.SetHeader("Cache-Control", "no-store")
		list, err := browserAccounts(c, db)
		if err != nil {
			return httpx.Write(c, Unavailable())
		}
		return httpx.Ok(c, list)
	}
}

// browserAccounts is everyone signed in on the calling browser, the current
// account first, each read from its own row: an account forbidden or deleted since
// it signed in is left out.
func browserAccounts(c *zip.Ctx, db orm.DB) ([]browserAccount, error) {
	ctx := c.Context()
	list := []browserAccount{}
	held, err := sessions.Accounts(ctx, c.Fiber(), db)
	if err != nil {
		return nil, Unanswered("session", err)
	}
	for _, sc := range held {
		u, err := store.GetUserByName(ctx, db, sc.Owner, sc.Name)
		if err = Unanswered("account", err); IsUnanswered(err) {
			return nil, err
		}
		if err != nil || u == nil || u.IsForbidden || u.IsDeleted {
			continue
		}
		list = append(list, browserAccount{
			Sub:         subjectOf(u),
			Owner:       u.Owner,
			Name:        u.Name,
			DisplayName: u.DisplayName,
			Email:       u.Email,
			Avatar:      u.Picture(),
		})
	}
	return list, nil
}

// accountsBody names the account to make current, by its subject.
type accountsBody struct {
	Current string `json:"current"`
}

// putAccounts makes one of the accounts signed in on this browser the current
// one — the account an account menu switches to — and answers the list in its new
// order, current first.
//
// Only an account ALREADY signed in here can be chosen, by the subject
// GET /v1/iam/accounts named it with; anything else is refused and the order is
// unchanged. Nobody is signed in or out, and nothing is granted: each account
// keeps resolving to its own row, its own org and its own roles, so switching
// cannot carry one account's standing to another. Like every write on the session
// cookie it is taken only from this site's own pages, as JSON.
func putAccounts(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()
		if sessions.Forgeable(sessions.RequestOf(c.Fiber())) {
			return httpx.Fail(c, http.StatusForbidden, sessions.ErrForgeable.Error(), "")
		}
		var in accountsBody
		if err := c.Bind(&in); err != nil || in.Current == "" {
			return httpx.Fail(c, http.StatusBadRequest, "name the account to switch to by its subject", "")
		}
		var found *sessions.Cookie
		list, err := sessions.Accounts(ctx, c.Fiber(), db)
		if err != nil {
			return httpx.Write(c, answerUnread("session", err))
		}
		for i := range list {
			u, err := store.GetUserByName(ctx, db, list[i].Owner, list[i].Name)
			if err = Unanswered("account", err); IsUnanswered(err) {
				return httpx.Write(c, Unavailable())
			}
			if err == nil && u != nil && !u.IsForbidden && !u.IsDeleted && subjectOf(u) == in.Current {
				found = &list[i]
				break
			}
		}
		if found == nil {
			return httpx.Fail(c, http.StatusNotFound, "that account is not signed in on this browser", "")
		}
		if _, err := sessions.Switch(ctx, c.Fiber(), db, found.Owner, found.Name); err != nil {
			return httpx.Fail(c, http.StatusForbidden, err.Error(), "")
		}
		// The list is read from the cookie the request carried, so put the chosen
		// account first here rather than reading it back from the response.
		out, err := browserAccounts(c, db)
		if err != nil {
			return httpx.Write(c, Unavailable())
		}
		for i, a := range out {
			if a.Sub == in.Current {
				out = append(append([]browserAccount{a}, out[:i]...), out[i+1:]...)
				break
			}
		}
		c.SetHeader("Cache-Control", "no-store")
		return httpx.Ok(c, out)
	}
}

// accountEnvelopeFor builds the get-account envelope for an already-resolved
// caller: the REDACTED user + organization in the casibase shape, or an error
// envelope when the user or org lookup fails. It is the ONE place the account
// envelope is assembled, shared by get-account and signin (the code→session
// exchange), so the two can never drift. status is the HTTP code to return with
// it (200 for both ok and the casibase "error" convention, 500 on a store fault).
func accountEnvelopeFor(ctx context.Context, db orm.DB, owner, name string) (accountResponse, int) {
	var (
		user    *schema.User
		userErr error
		org     *schema.Organization
		orgErr  error
	)
	if owner != "" {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			org, orgErr = store.GetOrganizationByName(ctx, db, owner)
		}()
		user, userErr = store.GetUserByName(ctx, db, owner, name)
		wg.Wait()
	} else {
		user, userErr = store.GetUserByName(ctx, db, owner, name)
	}
	if userErr != nil {
		return accountResponse{Status: "error", Msg: "server_error"}, 500
	}
	if user == nil {
		return accountResponse{Status: "error", Msg: "the user does not exist"}, 200
	}
	if user.Owner != owner {
		org, orgErr = store.GetOrganizationByName(ctx, db, user.Owner)
	}
	if orgErr != nil {
		return accountResponse{Status: "error", Msg: "server_error"}, 500
	}
	return accountResponse{
		Status: "ok",
		Sub:    subjectOf(user), // the stable `sub` (UUID, or owner/name pre-cutover)
		Name:   user.Name,
		Data:   user.Mask(), // owner + isAdmin survive; every secret stripped
		Data2:  org.Mask(),  // org master/default passwords masked
	}, 200
}

// errSignedOut is a write no credential on the request speaks for.
var errSignedOut = errors.New("please sign in first")

// asker is what a write presents to say who is asking: the identity host's
// session cookie VALUE with the request facts sessions.Forgeable judges it by,
// and a bearer.
type asker struct {
	Method string
	Cookie string
	Site   string // Sec-Fetch-Site
	Origin string // Origin
	Host   string // Host
	Type   string // Content-Type
	Bearer string
}

// callerOf resolves the principal a WRITE acts as, by SESSION COOKIE first (the
// portal) then bearer access token (the API) — two credentials, one identity.
// errSignedOut means neither names a live account; sessions.ErrForgeable means
// the cookie came on a request another page could have sent, with no bearer; an
// IsUnanswered error means the store could not say, which is neither.
//
// It answers the account's HOLDER, which is who every self-service write acts
// as: a bearer someone else acts through resolves nobody here — an impersonation,
// whose holder is an operator, and a delegation (as(), `act`), whose holder is the
// org key that minted it — because neither is the person it names. A delegated
// token founded orgs and took their keys for the person it named. Reads use
// readerOf.
func callerOf(ctx context.Context, c *zip.Ctx, db orm.DB) (owner, name string, err error) {
	return callerFrom(ctx, db, asker{
		Method: c.Method(),
		Cookie: c.Fiber().Cookies(sessions.CookieName),
		Site:   c.Header("Sec-Fetch-Site"),
		Origin: c.Header("Origin"),
		Host:   c.Header("Host"),
		Type:   c.Header("Content-Type"),
		Bearer: httpx.Bearer(c),
	})
}

// callerFrom is callerOf for a typed handler, which zip hands no *Ctx — it gets
// the same facts as bound header values instead. callerOf delegates here so one
// of the two cannot quietly become the lenient one.
//
// The cookie is spent only through sessions.WriterValue, the one rule for a write
// the cookie authorizes. A bearer is not ambient — no page can make a browser
// attach one — so a request carrying one is answered on it when its cookie may
// not be spent.
func callerFrom(ctx context.Context, db orm.DB, a asker) (owner, name string, err error) {
	sc, err := sessions.WriterValue(ctx, a.Cookie, sessions.Request{Method: a.Method, Site: a.Site, Origin: a.Origin, Host: a.Host, Type: a.Type}, db)
	if err != nil && !errors.Is(err, sessions.ErrForgeable) {
		return "", "", unread("session", err)
	}
	if sc != nil {
		return sessionAccount(ctx, db, sc)
	}
	if a.Bearer == "" {
		if err != nil {
			return "", "", err
		}
		return "", "", errSignedOut
	}
	owner, name, acted, err := bearerAccount(ctx, db, a.Bearer)
	if err != nil {
		return "", "", err
	}
	if acted {
		return "", "", errSignedOut
	}
	return owner, name, nil
}

// refuseCaller answers a raw write callerOf resolved nobody for: 403 for a cookie
// on a request another page could have sent, else the handler's own sign-in
// refusal msg.
func refuseCaller(c *zip.Ctx, err error, msg string) error {
	if IsUnanswered(err) {
		return httpx.Write(c, Unavailable())
	}
	if errors.Is(err, sessions.ErrForgeable) {
		return httpx.Fail(c, http.StatusForbidden, err.Error(), "")
	}
	return httpx.Err(c, msg)
}

// callerAnswer is refuseCaller for a typed handler, which returns its answer.
func callerAnswer(err error) *httpx.Answer {
	if IsUnanswered(err) {
		return Unavailable()
	}
	if errors.Is(err, sessions.ErrForgeable) {
		return httpx.Bad(http.StatusForbidden, err.Error(), "")
	}
	return httpx.Bad(400, errSignedOut.Error(), CodeLoginRequired)
}

// readerOf is callerOf for a READ: a bearer someone else acts through resolves to
// the person it names, so an operator sees that person's account as they would.
// Never for a write — a password, a passkey, a linked sign-in, a profile, an org —
// which is how an impersonation would outlive its fifteen minutes.
func readerOf(ctx context.Context, c *zip.Ctx, db orm.DB) (owner, name string, err error) {
	owner, name, _, err = accountOf(ctx, db, c.Fiber().Cookies(sessions.CookieName), httpx.Bearer(c))
	return owner, name, err
}

// accountOf is the resolution behind readerOf: the account a session cookie or a
// bearer speaks for, and whether someone else acts through that bearer (an
// impersonation, or a delegation naming its actor in `act`).
//
// A suspended or deleted account resolves nobody on either credential: a session
// outlives the suspension that ends its account, so the account is read on every
// call, not trusted from the session.
func accountOf(ctx context.Context, db orm.DB, sessionCookie, bearer string) (owner, name string, acted bool, err error) {
	sc, err := sessions.Lookup(ctx, sessionCookie, db)
	if err != nil {
		return "", "", false, unread("session", err)
	}
	if sc != nil {
		owner, name, err = sessionAccount(ctx, db, sc)
		return owner, name, false, err
	}
	if bearer == "" {
		return "", "", false, errSignedOut
	}
	return bearerAccount(ctx, db, bearer)
}

// unread is what a failed read of the caller's session or account says: that the
// store did not answer, or else that nobody is signed in.
func unread(read string, err error) error {
	if err = Unanswered(read, err); IsUnanswered(err) {
		return err
	}
	return errSignedOut
}

// sessionAccount is the live account a verified session names.
func sessionAccount(ctx context.Context, db orm.DB, sc *sessions.Cookie) (owner, name string, err error) {
	u, err := store.GetUserByName(ctx, db, sc.Owner, sc.Name)
	if err != nil {
		return "", "", unread("account", err)
	}
	if u == nil || u.IsForbidden || u.IsDeleted {
		return "", "", errSignedOut
	}
	return u.Owner, u.Name, nil
}

// bearerAccount is the live account a bearer speaks for, and whether someone else
// acts through it.
func bearerAccount(ctx context.Context, db orm.DB, bearer string) (owner, name string, acted bool, err error) {
	claims, err := verifyBearer(ctx, db, bearer)
	if IsUnanswered(err) {
		return "", "", false, err
	}
	if err != nil {
		return "", "", false, errSignedOut
	}
	// The `sub` is a stable UUID for a v2 token; resolve it to the real (owner,name)
	// so the account/whoami envelope reports the identity, not the opaque subject. A
	// subject with no user row (a machine token) is not an account caller.
	u, err := store.GetUserBySubject(ctx, db, claims.Subject)
	if err != nil {
		return "", "", false, unread("subject", err)
	}
	if u == nil || u.IsForbidden || u.IsDeleted {
		return "", "", false, errSignedOut
	}
	// An impersonation reads only while its operator may still impersonate.
	if claims.Imp {
		if _, err := Operator(ctx, db, claims); IsUnanswered(err) {
			return "", "", false, err
		} else if err != nil {
			return "", "", false, errSignedOut
		}
	}
	return u.Owner, u.Name, claims.Imp || claims.Act != nil, nil
}
