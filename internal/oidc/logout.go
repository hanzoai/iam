// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/sessions"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// PathSignIn is the hosted sign-in page (hanzoai/id App.tsx routes /login; the
// page reads the application from ?client_id). A signed-out browser lands there
// on the issuer origin the request arrived at, so a white-labelled brand lands on
// ITS OWN page rather than another tenant's.
const PathSignIn = "/login"

// logoutHandler ends a sign-in and sends the browser somewhere sensible. Accepts
// GET or POST, so it works as a plain link.
//
// It ACTUALLY signs you out — worth stating, because a logout that computes a
// redirect and answers {"status":"ok"} while ending no session and revoking no
// token is worse than none: the person on the shared machine believes it worked.
// Four things happen here, in this order:
//
//  1. The browser session dies — sid revoked server-side AND the cookie expired
//     (sessions.Clear), or, when `logout_hint` names one account, that account's
//     session alone (sessions.End), leaving everyone else signed in on the
//     browser. Server-side revocation is the load-bearing half: a copy of the
//     cookie taken before logout must not still resolve.
//  2. The relying party's tokens are revoked when an id_token_hint names it, so
//     the refresh token cannot mint a fresh access token after the human left.
//     Revocation state is authoritative — a JWT's `exp` still reads valid for
//     days, so expiry is necessary but never sufficient.
//  3. A navigating sign-out visits each of the issuer's other sign-in origins and
//     ends the same sessions there (nextSignout), because each holds its own.
//  4. Only then is a redirect considered, and only to a REGISTERED uri.
//
// The open-redirect guard: a redirect happens only when a VERIFIED
// id_token_hint (or client_id) identifies the application and that application
// has registered the target. Nobody can turn your logout link into a redirect to
// a site of their choosing.
//
// A GET is the end-session navigation (OIDC RP-Initiated Logout 1.0 §2), so it
// always ends on a page: the registered address when one was asked for, else
// this issuer's sign-in page for the application being signed out of. A relying
// party therefore needs no configuration to sign someone out. A POST is also how
// a program signs out, so it keeps the JSON answer unless it asks for HTML.
func logoutHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		ctx := c.Context()

		// (0) A relying party's sign-out form posted from another site arrives
		// without the session cookie, because SameSite=Lax keeps it off a cross-site
		// POST. Answering it would end nothing and still return the browser to the
		// relying party, which reads that as signed out while the session lives. So
		// the browser comes back here as a GET with the same parameters, the one
		// cross-site request the cookie rides on.
		if again, ok := crossSiteForm(c); ok {
			return c.Redirect(http.StatusSeeOther, again)
		}

		// (1) End the sessions the browser holds. First: it must happen whether or
		// not a hint is supplied, whether or not a redirect is asked for, and
		// whether or not any of what follows succeeds. The one thing that stops it
		// is a request another page could have sent (sessions.Clear, sessions.End),
		// which ends nothing and revokes nothing.
		//
		// `logout_hint` (RP-Initiated Logout 1.0 §2) names an account — by subject,
		// address or username, as a login_hint does — and only the accounts it names
		// are signed out (every one of them: an address two orgs share names both, and
		// a sign-out errs toward ending more); everyone else on the browser stays
		// signed in. A hint naming nobody here ends nothing. Without it, every account
		// here is signed out.
		ended, err := endSessions(c, db, param(c, "logout_hint"))
		if errors.Is(err, sessions.ErrForgeable) {
			return httpx.Fail(c, http.StatusForbidden, err.Error(), "")
		}
		// From here the browser holds none of the sessions it named. What could
		// not be ended on the server is said at the end, never answered as done.
		unended := err

		// The hint is verified — a forged or unsigned one yields nil — and is the
		// only thing that can name an application here, for BOTH the revocation and
		// the redirect. Resolved once.
		// id_token_hint first, then client_id. RP-Initiated Logout defines both, and
		// says client_id is there for exactly the case where the hint is not
		// available -- which is every SPA that did not keep the id_token. Without it
		// the lookup returns nil, step (3) refuses the redirect, and the person
		// lands on our sign-in page instead of back in the app they pressed
		// sign-out in. Nothing came back, which reads as sign-out being broken.
		//
		// It gives away nothing: the redirect must still be one the identified
		// application REGISTERED, so naming a client_id can only return a browser
		// to an address that client already owns.
		app, unread := appFromIDTokenHint(ctx, db, param(c, "id_token_hint"))
		if app == nil {
			var err error
			if app, err = appFromClientId(ctx, db, param(c, "client_id")); err != nil {
				unread = err
			}
		}
		// With no application read, the grant retired below may not be the one the
		// request named.
		if unread != nil && len(ended) > 0 {
			unended = unread
		}

		// (2) Retire the grant this relying party holds for each signed-out user.
		// Scoped to (user, app) deliberately: signing out of one application must
		// not silently tear down every other application the person is signed into,
		// which is what a revoke-everything would do. With no hint, the grant
		// retired is the one for the application the session itself names, so a
		// plain browser logout still leaves no mintable refresh token behind.
		//
		// Unless the person asked for every one (`everywhere=true`): the sign-out a
		// suite of first-party sites shares, where leaving one of them (hanzo.ai)
		// must leave the others (platform.hanzo.ai) too. It reaches only the
		// applications of the SAME organization as the one signed out of, so a
		// third-party app the person signed into through IAM keeps its grant, and
		// like the scoped default it needs the session: a hint alone retires nothing.
		for _, sc := range ended {
			application := sc.Application
			if app != nil {
				application = app.Name
			}
			if application == "" {
				continue
			}
			if err := revokeSignout(ctx, db, sc.Owner+"/"+sc.Name, application, app, everywhere(c)); err != nil {
				unended = err
				break
			}
		}
		if unended != nil {
			slog.Error("iam: a sign-out left sessions or grants live", "err", unended)
			return signoutUnfinished(c)
		}

		// (3) The same person holds a session of their own on each of this issuer's
		// sign-in origins (hanzo.ai signing in for hanzo.id), and one origin cannot
		// end another's host-only cookie. So a sign-out the browser is navigating
		// through visits each of them in turn, ending the same sessions there, and
		// only the last returns the browser where the client asked. Without it a
		// sign-out at hanzo.id left hanzo.ai's session alive, and the next sign-in
		// through hanzo.ai quietly reused it. A program's POST is answered here.
		if c.Method() == http.MethodGet || wantsHTML(c) {
			if next, ok := nextSignout(c, db); ok {
				return c.Redirect(http.StatusFound, next)
			}
		}

		// (4) Redirect only to an address the identified application registered.
		if redirect := param(c, "post_logout_redirect_uri"); redirect != "" && app != nil && app.IsRedirectUriValid(redirect) {
			if state := param(c, "state"); state != "" {
				sep := "?"
				if strings.Contains(redirect, "?") {
					sep = "&"
				}
				redirect += sep + "state=" + url.QueryEscape(state)
			}
			return c.Redirect(302, redirect)
		}
		// Anything else is refused as a target and falls through: a navigation
		// lands on the application's own home page when it registered that as a
		// sign-out address, else on the sign-in page; an API caller keeps the JSON
		// envelope it parses. Same logout either way — only the way it is reported
		// differs.
		if c.Method() == http.MethodGet || wantsHTML(c) {
			if home := signedOutHome(app); home != "" {
				return c.Redirect(302, home)
			}
			page, err := signInPage(c, app)
			if err != nil {
				return httpx.Fail(c, http.StatusInternalServerError, "server_error", "")
			}
			return c.Redirect(302, page)
		}
		return c.JSON(200, map[string]string{"status": "ok"})
	}
}

// signedOutHome is where a sign-out lands when the address it asked for is not
// one the application registered: the application's home page, but only when the
// application also registered that page as a sign-out address, so the fallback
// never sends anyone where a registration does not. A home page is recorded
// without its trailing slash ("https://hanzo.team") and registered with it, so
// both spellings are tried. "" when there is none: the sign-in page then, which
// for a browser that knows several accounts is the account chooser — not where a
// person who just signed out expects to be (hanzo-inc/cloud#1136).
func signedOutHome(app *schema.Application) string {
	if app == nil || app.HomepageUrl == "" {
		return ""
	}
	for _, home := range []string{app.HomepageUrl, strings.TrimRight(app.HomepageUrl, "/") + "/"} {
		if app.IsRedirectUriValid(home) {
			return home
		}
	}
	return ""
}

// signInPage is this issuer's hosted sign-in page for app, or the issuer's
// default sign-in when no application was identified.
func signInPage(c *zip.Ctx, app *schema.Application) (string, error) {
	iss, err := tokenIssuer(c)
	if err != nil {
		return "", err
	}
	page := iss + PathSignIn
	if app != nil && app.ClientId != "" {
		page += "?" + url.Values{"client_id": {app.ClientId}}.Encode()
	}
	return page, nil
}

// wantsHTML reports whether a POST comes from a browser form rather than a
// program calling the API. Browsers send `Accept: text/html,…` on a form
// navigation and every API client sends either application/json or the `*/*`
// default, so the question is answerable from Accept alone — with one carve-out:
// fetch/XHR from a page inherits nothing useful, so an explicit XMLHttpRequest
// marker or a JSON preference wins regardless.
//
// The default is JSON: a program that POSTs and expresses no preference gets the
// envelope it parses.
func wantsHTML(c *zip.Ctx) bool {
	if strings.EqualFold(c.Header("X-Requested-With"), "XMLHttpRequest") {
		return false
	}
	accept := c.Header("Accept")
	if strings.Contains(accept, "application/json") {
		return false
	}
	return strings.Contains(accept, "text/html")
}

// everywhere reports whether a sign-out asks to leave every application of the
// organization it is signing out of, not only that one.
func everywhere(c *zip.Ctx) bool {
	v := strings.ToLower(param(c, "everywhere"))
	return v == "true" || v == "1"
}

// signoutUnfinishedMessage is what a person is told when this browser is signed
// out and the server could not end everything.
const signoutUnfinishedMessage = "You are signed out in this browser. Some apps may still be signed in. To end them, sign in again and then sign out."

// signoutUnfinished answers such a sign-out: a page for a browser, the refusal
// envelope for a program.
func signoutUnfinished(c *zip.Ctx) error {
	c.SetHeader("Cache-Control", "no-store")
	if c.Method() != http.MethodGet && !wantsHTML(c) {
		return httpx.Fail(c, http.StatusServiceUnavailable, signoutUnfinishedMessage, "")
	}
	c.SetHeader("Content-Type", "text/html; charset=utf-8")
	return c.String(http.StatusServiceUnavailable, `<!doctype html><html lang="en"><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width, initial-scale=1"><title>Signed out in this browser</title>`+
		`<p>`+signoutUnfinishedMessage+`</p>`)
}

// revokeSignout retires what one signed-out user holds: the grant for
// application, its siblings when every one was asked for, and those that share
// its sign-out.
func revokeSignout(ctx context.Context, db orm.DB, user, application string, app *schema.Application, all bool) error {
	if err := revokeGrant(ctx, db, user, application); err != nil {
		return err
	}
	if all {
		if err := revokeSiblings(ctx, db, user, application, app); err != nil {
			return err
		}
	}
	return revokeShared(ctx, db, user, application, app)
}

// named is the application called name, nil when there is none to read: not
// there, or a row that cannot be decoded.
func named(ctx context.Context, db orm.DB, name string) (*schema.Application, error) {
	found, err := store.GetApplicationNamed(ctx, db, name)
	if store.Unreadable(err) {
		return nil, nil
	}
	return found, err
}

// applicationAs is the application registered as id, on the same terms as named.
func applicationAs(ctx context.Context, db orm.DB, id string) (*schema.Application, error) {
	found, err := store.GetApplicationByClientId(ctx, db, id)
	if store.Unreadable(err) {
		return nil, nil
	}
	return found, err
}

// revokeSiblings retires the grant a user holds for every application of the
// organization `application` belongs to (`app` when the request named it, else
// the one the session was opened for). The organization is read off each
// application row, never the token's own Organization, which some mints stamp
// with the user's org instead. An application that cannot be resolved is left
// alone: retiring a grant nobody can place in the organization would be the
// revoke-everything this exists to avoid.
func revokeSiblings(ctx context.Context, db orm.DB, user, application string, app *schema.Application) error {
	if app == nil {
		found, err := named(ctx, db, application)
		if err != nil || found == nil {
			return err
		}
		app = found
	}
	if app.Organization == "" {
		return nil
	}
	// The applications of that organization, by name; one that cannot be resolved
	// is not one of them.
	inOrg := map[string]bool{application: false}
	return revokeRows(ctx, db, func(q orm.DB) orm.Query {
		return q.Query("tokens").Filter("User=", user)
	}, func(tx orm.DB, row *schema.Token) (bool, error) {
		yes, known := inOrg[row.Application]
		if !known && row.Application != "" {
			sibling, err := named(ctx, tx, row.Application)
			if err != nil {
				return false, err
			}
			yes = sibling != nil && sibling.Organization == app.Organization
			inOrg[row.Application] = yes
		}
		return yes, nil
	})
}

// isDelegatedGrant reports whether row is a delegated run's token ('dl-'), which
// a named client minted for work already under way (delegate.go). A sign-out
// leaves it: it ends at its own deadline, or by PathRevoke.
func isDelegatedGrant(row *schema.Token) bool {
	return row != nil && strings.HasPrefix(row.Name, "dl-")
}

// grants reports whether row can still grant something at now: an access token
// not yet expired, a refresh token not yet expired, a code not yet redeemed, or a
// request a person is asked to approve.
func grants(row *schema.Token, now int64) bool {
	switch {
	case row.UserCode != "":
		return true
	case row.Code != "" && !row.CodeIsUsed && (row.CodeExpireIn == 0 || now <= row.CodeExpireIn):
		return true
	case row.RefreshTokenHash != "" && (row.RefreshExpireIn == 0 || now <= row.RefreshExpireIn):
		return true
	case row.AccessTokenHash != "":
		// A code is redeemed by CodeExpireIn at the latest, and the access token
		// lives from then.
		from := max(row.Issued(), row.CodeExpireIn)
		return row.ExpiresIn <= 0 || row.Issued() == 0 || now <= from+int64(row.ExpiresIn)
	}
	return false
}

// revokeRows deletes every row query matches that can still grant something and
// that wanted accepts, and the whole refresh family of one already rotated. A
// page of rows and the families it names are one transaction, so no rotation
// escapes into a row already passed. A row that cannot be decoded is deleted by its key.
func revokeRows(ctx context.Context, db orm.DB, query func(orm.DB) orm.Query, wanted func(orm.DB, *schema.Token) (bool, error)) error {
	now := nowFunc().Unix()
	return store.Each(ctx, db, query, func(tx orm.DB, page []store.Row[schema.Token]) error {
		families := map[string]bool{}
		for _, row := range page {
			if t := row.Val; t != nil {
				if isDelegatedGrant(t) || !grants(t, now) {
					continue
				}
				if yes, err := wanted(tx, t); err != nil {
					return err
				} else if !yes {
					continue
				}
				// Only a consumed row has a successor. Any other goes by itself: a
				// rotation of it that commits first is found consumed when the page
				// is run again.
				if f := t.RefreshFamily; f != "" && t.RefreshConsumed {
					if !families[f] {
						families[f] = true
						if err := revokeRefreshFamily(ctx, tx, f); err != nil {
							return err
						}
					}
					continue
				}
			}
			if err := tx.Delete(ctx, row.Key); err != nil {
				return err
			}
		}
		return nil
	})
}

// envSignoutApps names, by clientId, the applications that share one sign-out:
// leaving any of them leaves them all, whatever the client asked. It is the
// deployment's statement that a set of sites is one product to the person —
// hanzo.ai (hanzo-app) and platform.hanzo.ai (hanzo-cloud) sign in from one
// session, so a sign-out on either that left the other minting would leave the
// person signed in where they believe they are not. Unset, no sign-out reaches
// past its own application unless it asks (`everywhere`).
const envSignoutApps = "IAM_SIGNOUT_APPS"

// revokeShared retires the user's grant to every application on
// IAM_SIGNOUT_APPS when the application signed out of (`app` when the request
// named it, else the one the session was opened for) is itself on the list. An
// application off the list, or a listed clientId no row answers, is untouched.
func revokeShared(ctx context.Context, db orm.DB, user, application string, app *schema.Application) error {
	if app == nil {
		found, err := named(ctx, db, application)
		if err != nil || found == nil {
			return err
		}
		app = found
	}
	if !appInList(envSignoutApps, app.ClientId) {
		return nil
	}
	for _, clientID := range strings.FieldsFunc(os.Getenv(envSignoutApps), func(r rune) bool { return r == ',' || r == ' ' }) {
		if clientID == app.ClientId {
			continue
		}
		shared, err := applicationAs(ctx, db, clientID)
		if err != nil {
			return err
		}
		if shared == nil {
			continue
		}
		if err := revokeGrant(ctx, db, user, shared.Name); err != nil {
			return err
		}
	}
	return nil
}

// revokeGrant ends what a user holds for one application: every row that can
// still grant something, with the whole refresh-rotation family each belongs to.
// The family sweep is what makes it a revocation rather than a gesture: a refresh
// chain rotates into NEW rows, so deleting only the rows found by (user, app) can
// leave a rotated descendant alive and mintable. A row already gone is revoked,
// so the sweep is safe to repeat.
func revokeGrant(ctx context.Context, db orm.DB, user, application string) error {
	if user == "" || application == "" {
		return nil
	}
	return revokeRows(ctx, db, func(q orm.DB) orm.Query {
		return q.Query("tokens").Filter("User=", user).Filter("Application=", application)
	}, func(orm.DB, *schema.Token) (bool, error) { return true, nil })
}

// appFromIDTokenHint resolves the application an id_token_hint was issued to, but
// only when the hint's signature verifies. A forged or unsigned hint yields nil,
// so it can never authorize a redirect.
//
// verifyHint, so the EXPIRY is not enforced — one parameter, one meaning, the
// same rule the silent authorize applies. A relying party sends the last id
// token it holds, and an id token is short next to the session it describes: a
// browser signed in for longer than one has run out of them entirely, because a
// refresh renews the access token and leaves the id token as first issued. Read
// with expiry enforced, every such logout loses its hint — which is the ONE
// thing that names the application, so the grant stays mintable and the person
// is left at the issuer instead of back where they signed out.
//
// It costs nothing to accept. A hint is not a credential and grants nothing; it
// only names who the client believes is signed in. The signature stays
// mandatory, the application still comes from the token's own audience, and the
// redirect still has to be one that application registered.
// appFromClientId resolves the relying party from a bare client_id. It proves
// nothing about the caller -- the registered-redirect check in step (3) is the
// boundary, not this lookup.
func appFromClientId(ctx context.Context, db orm.DB, clientId string) (*schema.Application, error) {
	if clientId == "" {
		return nil, nil
	}
	return applicationAs(ctx, db, clientId)
}

func appFromIDTokenHint(ctx context.Context, db orm.DB, hint string) (*schema.Application, error) {
	if hint == "" {
		return nil, nil
	}
	claims, err := verifyHint(ctx, db, hint)
	if IsUnanswered(err) {
		return nil, err
	}
	if err != nil || len(claims.Audience) == 0 {
		return nil, nil
	}
	return applicationAs(ctx, db, claims.Audience[0])
}

// crossSiteForm reports whether a sign-out is a form another site posted, top
// level, with no session cookie, and if so the GET of this endpoint carrying its
// parameters. A form posted into a frame is not one: the GET inside a cross-site
// frame carries no Lax cookie either.
func crossSiteForm(c *zip.Ctx) (string, bool) {
	f := c.Fiber()
	if f.Method() != http.MethodPost || f.Cookies(sessions.CookieName) != "" ||
		f.Get("Sec-Fetch-Site") != "cross-site" || f.Get("Sec-Fetch-Mode") != "navigate" || f.Get("Sec-Fetch-Dest") != "document" {
		return "", false
	}
	q := url.Values{}
	for k, v := range f.Request().URI().QueryArgs().All() {
		q.Add(string(k), string(v))
	}
	for k, v := range f.Request().PostArgs().All() {
		q.Add(string(k), string(v))
	}
	if len(q) == 0 {
		return PathLogout, true
	}
	return PathLogout + "?" + q.Encode(), true
}

// endSessions ends the browser's sessions for a sign-out: every account hint
// names (sessions.End), or every account when hint is empty (sessions.Clear). It
// returns the sessions that ended.
func endSessions(c *zip.Ctx, db orm.DB, hint string) ([]sessions.Cookie, error) {
	ctx := c.Context()
	if hint == "" {
		return sessions.Clear(ctx, c.Fiber(), db)
	}
	var unread error
	ended, err := sessions.End(ctx, c.Fiber(), db, func(sc sessions.Cookie) bool {
		u, err := store.GetUserByName(ctx, db, sc.Owner, sc.Name)
		// An account that cannot be read may be the one named: a sign-out errs
		// toward ending more.
		if err != nil && !store.Unreadable(err) {
			unread = err
			return true
		}
		return err == nil && u != nil && names(u, hint)
	})
	if err == nil && unread != nil {
		err = fmt.Errorf("%w: %w", sessions.ErrUnended, unread)
	}
	return ended, err
}

// signoutCarried are the end-session parameters a sign-out carries from one
// sign-in origin to the next, so the last one ends the same sessions and returns
// the browser where the client asked.
var signoutCarried = []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state", "logout_hint", "everywhere"}

// nextSignout is the end-session address on the next of this issuer's sign-in
// origins a navigating sign-out still has to visit, or false when this origin is
// the last.
//
// The origins are the issuer and every sign-in origin IAM_FEDERATION_ORIGIN_MAP
// names for a host of that issuer — trusted config, never the request, so the walk
// cannot be pointed anywhere else. `chain` names the origin the sign-out started
// at, sealed with a MAC over the platform signing key (sealChain), because a
// request that could name it could skip an origin; an unsealed or foreign chain is
// read as no chain, and the walk starts from here. It visits every other origin
// once, in sorted order, each hop strictly forward, so it ends after at most one
// hop per origin. A request on a host that is none of them (an alias, which holds
// no session) starts no walk.
func nextSignout(c *zip.Ctx, db orm.DB) (string, bool) {
	host := strings.TrimSpace(c.Host())
	iss, err := resolveIssuer(host)
	if err != nil {
		return "", false
	}
	origins := signoutOrigins(iss)
	here := ""
	for _, o := range origins {
		if u, err := url.Parse(o); err == nil && sameAddress(u.Host, host) {
			here = o
		}
	}
	if here == "" {
		return "", false
	}
	start := openChain(c.Context(), db, param(c, "chain"))
	if !slices.Contains(origins, start) {
		start = here
	}
	rest := slices.DeleteFunc(slices.Clone(origins), func(o string) bool { return o == start })
	next := ""
	if here == start {
		if len(rest) > 0 {
			next = rest[0]
		}
	} else if i := slices.Index(rest, here); i >= 0 && i+1 < len(rest) {
		next = rest[i+1]
	}
	if next == "" {
		return "", false
	}
	q := url.Values{}
	for _, k := range signoutCarried {
		if v := param(c, k); v != "" {
			q.Set(k, v)
		}
	}
	seal, err := sealChain(c.Context(), db, start)
	if err != nil {
		return "", false
	}
	q.Set("chain", seal)
	return next + PathLogout + "?" + q.Encode(), true
}

// chainKey is the MAC key a sign-out walk seals its starting origin with: the
// session cookie's key, so every replica and every origin of one deployment reads
// the same seal and nothing new is provisioned.
func chainKey(ctx context.Context, db orm.DB) ([]byte, error) {
	cert, err := store.PlatformSigningCert(ctx, db)
	if err != nil || cert == nil {
		return nil, errors.New("no platform signing cert to seal a sign-out")
	}
	return sessions.SessionKey(cert.PrivateKey), nil
}

// sealChain is `<origin>~<mac>`: the origin a sign-out started at, and proof that
// this server wrote it.
func sealChain(ctx context.Context, db orm.DB, origin string) (string, error) {
	key, err := chainKey(ctx, db)
	if err != nil {
		return "", err
	}
	return origin + "~" + chainMAC(key, origin), nil
}

// openChain is the origin a sealed chain names, or "" when the seal is missing,
// malformed or not this server's.
func openChain(ctx context.Context, db orm.DB, sealed string) string {
	i := strings.LastIndex(sealed, "~")
	if i <= 0 {
		return ""
	}
	key, err := chainKey(ctx, db)
	if err != nil {
		return ""
	}
	origin, mac := sealed[:i], sealed[i+1:]
	if !hmac.Equal([]byte(mac), []byte(chainMAC(key, origin))) {
		return ""
	}
	return origin
}

func chainMAC(key []byte, origin string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("signout-chain\x00" + origin))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// signoutOrigins is every origin a browser may hold a session of iss's on: iss
// itself, each sign-in origin the map names for a host whose issuer is iss, and, while the
// platform issuer moves, the other platform host (peerOrigins), sorted and without repeats.
func signoutOrigins(iss string) []string {
	out := []string{oneSpelling(iss)}
	if r := activeFederationResolver.Load(); r != nil {
		for host, origin := range r.byHost {
			if hostIss, err := resolveIssuer(host); err == nil && hostIss == iss {
				out = append(out, origin)
			}
		}
	}
	if peers := peerOrigins(); slices.Contains(peers, out[0]) {
		out = append(out, peers...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// oneSpelling is an issuer in a sign-in origin's spelling (signinOrigin: no
// default port, host lowercased), so an issuer configured as https://hanzo.id:443
// and the map's https://hanzo.id are one origin, not two the walk ping-pongs
// between. An issuer that is no https origin (a dev http one) is kept as written.
func oneSpelling(iss string) string {
	if o, err := signinOrigin(iss); err == nil {
		return o
	}
	return iss
}
