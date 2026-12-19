// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// A runner credential: how a process of the Factory holds standing to register and
// take one owner's jobs without a shared account and without a person at the keyboard.
//
//	POST   /v1/iam/credentials        a person asks for one, with their own access token
//	GET    /v1/iam/credentials        they list theirs, and those of orgs they administer
//	DELETE /v1/iam/credentials/<id>   the person, an administrator of its org, or a
//	                                  SuperAdmin ends it
//	POST   /v1/iam/oauth/token        the holder exchanges it (RFC 7523, jwt-bearer)
//
// The credential is an assertion IAM signs (runnerCredentialTyp, in the shape of an
// agent's: agent.go) whose subject is the id of a row (schema.RunnerCredential). The
// assertion states nothing about who may use it; the row and the person behind it do,
// and IAM asks both at EVERY exchange. So the credential never rotates and never
// widens: a revocation, a person who is gone, banned or voided, a person who changed
// their password since, a person who stopped owning the org, an application that left
// IAM_RUNNER_APPS, each ends it at its next exchange, and the access tokens it already
// yielded live at most runnerAccessTTL.
//
// Who may hold one is decided in one place, runnerIdentity, from the person's rows
// and never from claims in the token that asked: for themselves, or for an org they
// own or administer (the platform's own brands and namespaces included, by their named
// owners and administrators), never a SuperAdmin's, never a reserved org or a brand's
// directory, never above `runner`. Issuing is the most deliberate act of a sign-in, so its request is held to
// more than the others: the access token must be the person's own, issued to an
// application on IAM_RUNNER_ISSUERS, and of a grant whose sign-in is no older than
// runnerRecent (Token.AuthTime; a refresh does not renew it). It is not a program's, not
// an actor's, not an impersonation, and never a runner's own token.

const (
	// runnerCredentialTyp is the JOSE `typ` of the assertion IAM signs for a runner
	// credential: what tells the jwt-bearer grant the assertion is its own.
	runnerCredentialTyp = "runner-credential+jwt"
	// runnerIDPrefix begins a credential's id.
	runnerIDPrefix = "rcr_"

	// runnerAccessTTL is the longest an access token of a credential lives. A holder
	// asks again a minute before it ends, and a job that outlives it asks again.
	runnerAccessTTL = 12 * time.Minute
	// A credential lives as long as its issuer asks, in this range. It does not
	// rotate, so its life is the window a copied credential is good for; a runner that
	// takes one job asks for one that ends with the job.
	runnerCredentialMin     = time.Minute
	runnerCredentialDefault = 24 * time.Hour
	runnerCredentialMax     = 168 * time.Hour
	// runnerRecent is how old the sign-in behind an issuing request may be.
	runnerRecent = 10 * time.Minute

	runnerBodyLimit = 4096
	runnerLabelMax  = 64
	// runnerListMax is the most ended credentials one page of a listing returns, newest
	// first. Live ones are never cut off: the most a person holds is bounded by what one
	// person may issue (runnerLivePerPerson), and an org's by those who administer it.
	runnerListMax = 200

	// What one person may issue: so many an hour, and so many live at once. What one
	// credential may exchange: so many a minute, since each is audited. These are
	// held in memory by each replica, so a deployment of n replicas allows up to n times
	// as many; the live cap is the store's and holds across them.
	runnerIssueWindow            = time.Hour
	runnerIssuesPerPerson        = 30
	runnerLivePerPerson          = 50
	runnerExchangeWindow         = time.Minute
	runnerExchangesPerCredential = 30
	// A refused exchange of a known credential is recorded, at most this many an hour.
	runnerRefusalsPerCredential = 3
)

var (
	runnerIssues    = newBudget(runnerIssueWindow, runnerIssuesPerPerson)
	runnerExchanges = newBudget(runnerExchangeWindow, runnerExchangesPerCredential)
	runnerRefusals  = newBudget(time.Hour, runnerRefusalsPerCredential)
)

// routeCredentials registers the issue, the listing and the revocation on the PUBLIC
// group: each authenticates itself by the bearer it is sent, as userinfo and
// impersonate do.
func routeCredentials(r *zip.Group, db orm.DB) {
	r.Raw(http.MethodPost, PathCredentials, issueCredentialHandler(db))
	r.Raw(http.MethodGet, PathCredentials, listCredentialsHandler(db))
	r.Raw(http.MethodDelete, PathCredentials+"/:id", revokeCredentialHandler(db))
}

// credentialRequest is what a person asks for. Nothing else is read: a field the
// request invents is refused rather than ignored.
type credentialRequest struct {
	// For is the org the credential acts for; absent, the person's own.
	For string `json:"for"`
	// Scope is `runner`, the only scope a credential carries.
	Scope string `json:"scope"`
	// Resource is the application the credential is for, by client id.
	Resource string `json:"resource"`
	// TTL is how long the credential may be exchanged, a Go duration such as 720h.
	TTL string `json:"ttl"`
	// Name is a label for whoever lists or revokes it.
	Name string `json:"name"`
}

// credentialResponse is the issued credential. It is shown once: IAM keeps the row
// and no copy of the assertion.
type credentialResponse struct {
	ID         string `json:"id"`
	Credential string `json:"credential"`
	Expires    string `json:"expires"`
}

// issueCredentialHandler issues a runner credential to the person whose own access
// token it is sent, for themselves or for an organization they own or administer.
//
// The credential acts as that person for exactly one owner and carries exactly the
// `runner` scope, for the application named as the resource. It is an assertion to be
// exchanged at the token endpoint, never a bearer for anything of IAM's. Every
// issue is audited under the org it acts for. A person is held to so many an hour and
// so many at once, counted once the request is one that would be issued.
func issueCredentialHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		setTokenCacheHeaders(c)
		ctx := c.Context()
		now := nowFunc()

		user, claims, refused := credentialRequester(c, db, true)
		if user == nil {
			return refused
		}

		body := c.Body()
		if len(body) == 0 || len(body) > runnerBodyLimit {
			return tokenError(c, 400, "invalid_request", "the body must be a JSON object")
		}
		var in credentialRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return tokenError(c, 400, "invalid_request", "the body must be a JSON object of for, scope, resource, ttl and name")
		}

		if f := strings.Fields(in.Scope); len(f) != 1 || f[0] != runnerScope {
			return tokenError(c, 400, "invalid_scope", "a runner credential carries the scope runner and no other")
		}
		if in.Resource == "" {
			return tokenError(c, 400, "invalid_request", "resource names the application the credential is for")
		}
		app, err := store.GetApplicationByClientId(ctx, db, in.Resource)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		if !runnerAllowed(app) {
			return tokenError(c, 400, "invalid_target", "that application takes no runner credential")
		}
		ttl := runnerCredentialDefault
		if in.TTL != "" {
			d, err := time.ParseDuration(in.TTL)
			if err != nil || d < runnerCredentialMin || d > runnerCredentialMax {
				return tokenError(c, 400, "invalid_request", "ttl is a duration from 1m to 168h")
			}
			ttl = d
		}
		label := strings.TrimSpace(in.Name)
		if utf8.RuneCountInString(label) > runnerLabelMax || strings.ContainsFunc(label, unprintable) {
			return tokenError(c, 400, "invalid_request", "name is at most 64 characters, with no control characters")
		}

		rid, err := newPrefixedID(runnerIDPrefix)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		id := identityOf(ctx, db, user)
		m := RunnerMarker{Kind: runnerOfPerson, For: id.Id, ID: rid}
		if in.For != "" {
			if err := schema.OrgName(in.For); err != nil {
				return tokenError(c, 400, "invalid_request", err.Error())
			}
			m.Kind, m.For = runnerOfOrg, in.For
		}
		acting, err := runnerIdentity(id, m)
		if err != nil {
			return tokenError(c, 403, "access_denied", "a runner credential is held by a person for themselves, or by an owner or administrator for their org")
		}
		if !runnerIssues.within("s:"+claims.Subject, now) {
			return runnerLimited(c, runnerIssues.left("s:"+claims.Subject, now))
		}
		live, err := store.LiveRunnerCredentials(ctx, db, user.Owner+"/"+user.Name, now)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		if live >= runnerLivePerPerson {
			return tokenError(c, 403, "access_denied", "you hold the most runner credentials allowed; revoke one first")
		}

		iss, err := tokenIssuer(c)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		until := now.Add(ttl)
		assertion, err := runnerAssertionFor(ctx, db, app, rid, iss, now, until, originOf(c))
		if err != nil {
			return mintError(c, err)
		}

		row := &schema.RunnerCredential{
			Org:     acting.Orgs[0].Org,
			Kind:    m.Kind,
			For:     m.For,
			Subject: id.Id,
			User:    user.Owner + "/" + user.Name,
			Client:  app.ClientId,
			Label:   label,
			Expires: until.UTC().Format(time.RFC3339),
		}
		row.Owner, row.Name = app.Owner, rid
		row.CreatedTime = now.UTC().Format(time.RFC3339)
		entry := runnerTrail(c, row, schema.ActionRunnerIssue, row.User, http.StatusOK, label)
		err = db.RunInTransaction(ctx, func(tx orm.DB) error {
			stored := orm.New[schema.RunnerCredential](tx)
			model := stored.Model
			*stored = *row
			stored.Model = model
			stored.SetId(row.Owner + "/" + row.Name)
			if err := stored.CreateCtx(ctx); err != nil {
				return err
			}
			return store.Append(ctx, tx, entry)
		})
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		return c.JSON(200, credentialResponse{ID: rid, Credential: assertion, Expires: row.Expires})
	}
}

// credentialItem is one credential in a listing: everything about it but the credential,
// which IAM never kept.
type credentialItem struct {
	ID string `json:"id"`
	// Kind is "person" or "org", and For is whom.
	Kind string `json:"kind"`
	For  string `json:"for"`
	// Name is the label its issuer gave it, Client the application it is for, and By
	// the person who issued it.
	Name   string `json:"name,omitempty"`
	Client string `json:"client"`
	By     string `json:"by"`
	// Created, Expires and Used are RFC 3339 in UTC; Used is the last exchange, absent
	// for one never exchanged.
	Created string `json:"created"`
	Expires string `json:"expires"`
	Used    string `json:"used,omitempty"`
	// Status is "live", "revoked" or "expired".
	Status string `json:"status"`
}

// listCredentialsHandler lists the runner credentials the person whose own access token
// it is sent holds, and those of the orgs they own or administer (the rule that lets
// them issue one for the org). Every live credential comes first, newest first, and none
// is ever left out; the ended ones (revoked or expired) follow, newest first and at most
// runnerListMax, and `next` names the last of them when more remain, which `after` takes
// to read on (the ended ones only). It shows each credential's id, owner, label,
// application, issuer, creation, expiry, last use and status, and never the credential.
func listCredentialsHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		setTokenCacheHeaders(c)
		ctx := c.Context()
		now := nowFunc()

		user, _, refused := credentialRequester(c, db, false)
		if user == nil {
			return refused
		}
		rows, err := store.ListRunnerCredentials(ctx, db, user.Owner+"/"+user.Name, administered(identityOf(ctx, db, user)))
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		var live, ended []*schema.RunnerCredential
		for _, r := range rows {
			if credentialStatus(r, now) == "live" {
				live = append(live, r)
			} else {
				ended = append(ended, r)
			}
		}
		if after := c.Query("after"); after != "" {
			i := slices.IndexFunc(ended, func(r *schema.RunnerCredential) bool { return r.Name == after })
			if i < 0 {
				return tokenError(c, 400, "invalid_request", "after names no ended credential of yours")
			}
			live, ended = nil, ended[i+1:]
		}
		next := ""
		if len(ended) > runnerListMax {
			ended = ended[:runnerListMax]
			next = ended[len(ended)-1].Name
		}
		out := make([]credentialItem, 0, len(live)+len(ended))
		for _, r := range slices.Concat(live, ended) {
			out = append(out, credentialItem{
				ID: r.Name, Kind: r.Kind, For: r.For, Name: r.Label, Client: r.Client, By: r.User,
				Created: r.CreatedTime, Expires: r.Expires, Used: r.Used, Status: credentialStatus(r, now),
			})
		}
		answer := map[string]any{"credentials": out}
		if next != "" {
			answer["next"] = next
		}
		return c.JSON(200, answer)
	}
}

// credentialStatus is "revoked", "expired" or "live" at now. A row whose expiry is not a
// time is expired: nothing exchanges it.
func credentialStatus(r *schema.RunnerCredential, now time.Time) string {
	until, err := time.Parse(time.RFC3339, r.Expires)
	switch {
	case r.Revoked:
		return "revoked"
	case err != nil || !now.Before(until):
		return "expired"
	}
	return "live"
}

// administered is the orgs the identity may hold a runner credential for (runnerIdentity):
// the ones they own or administer, less a reserved org and a brand's directory.
func administered(id Identity) []string {
	var out []string
	for _, o := range id.Orgs {
		if _, err := runnerIdentity(id, RunnerMarker{Kind: runnerOfOrg, For: o.Org, ID: "-"}); err == nil {
			out = append(out, o.Org)
		}
	}
	return out
}

// revokeCredentialHandler ends a runner credential: the person who issued it, an
// owner or administrator of the org it acts for, or a SuperAdmin may. The person who
// issued it ends it at any age of their sign-in; anyone else, on a sign-in of their own
// within ten minutes. It answers 204 whether the credential was live or already ended,
// and 404 for one that is unknown or not the caller's to end, so it names no credential
// to a stranger.
func revokeCredentialHandler(db orm.DB) zip.Handler {
	return func(c *zip.Ctx) error {
		setTokenCacheHeaders(c)
		ctx := c.Context()
		now := nowFunc()

		user, _, refused := credentialRequester(c, db, false)
		if user == nil {
			return refused
		}
		rid := c.Param("id")
		if !validPrefixedID(rid, runnerIDPrefix) {
			return tokenError(c, 404, "not_found", "no such credential")
		}
		row, err := store.GetRunnerCredential(ctx, db, rid)
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		actor := user.Owner + "/" + user.Name
		if row == nil || !mayRevoke(ctx, db, user, row) {
			return tokenError(c, 404, "not_found", "no such credential")
		}
		// A person ends their own credential at any age of their sign-in: it only narrows
		// what a stolen token can do. Ending another person's, as an administrator of the
		// org or a SuperAdmin, takes the recent sign-in an issue does, so a stolen
		// administrator's token cannot stop an org's runners.
		if row.User != actor {
			recent, err := signedInRecently(ctx, db, bearerToken(c), user, now)
			if err != nil {
				return tokenError(c, 500, "server_error", "")
			}
			if !recent {
				return demandSignIn(c, "another person's runner credential is ended")
			}
		}
		entry := runnerTrail(c, row, schema.ActionRunnerRevoke, actor, http.StatusOK, "")
		err = db.RunInTransaction(ctx, func(tx orm.DB) error {
			cur, err := orm.GetForUpdate[schema.RunnerCredential](tx, row.Key().Encode())
			if err != nil {
				return err
			}
			if cur.Revoked {
				return nil
			}
			cur.Revoked, cur.RevokedBy, cur.RevokedTime = true, actor, now.UTC().Format(time.RFC3339)
			if err := cur.UpdateCtx(ctx); err != nil {
				return err
			}
			return store.Append(ctx, tx, entry)
		})
		if errors.Is(err, orm.ErrNotFound) {
			return tokenError(c, 404, "not_found", "no such credential")
		}
		if err != nil {
			return tokenError(c, 500, "server_error", "")
		}
		return c.NoContent(204)
	}
}

// mayRevoke reports whether user may end row: they issued it, they own or administer
// the org it acts for (the same rule that let them issue it, asked of their rows now),
// or they are a SuperAdmin, whose revocation only ever narrows and is audited.
func mayRevoke(ctx context.Context, db orm.DB, user *schema.User, row *schema.RunnerCredential) bool {
	if row.User == user.Owner+"/"+user.Name || user.SuperAdmin() {
		return true
	}
	if row.Kind != runnerOfOrg {
		return false
	}
	_, err := runnerIdentity(identityOf(ctx, db, user), RunnerMarker{Kind: runnerOfOrg, For: row.For, ID: row.Name})
	return err == nil
}

// credentialRequester resolves the person a request about runner credentials speaks
// for, from the bearer it carries. A refusal is already answered and the user is nil.
//
// The bearer is the person's own sign-in: an access token IAM issued (verifyBearer,
// which refuses a runner's, a confined token and a voided one), not a program's, not
// an actor's and not an impersonation, issued to an application of the platform's own
// and not one a tenant registered, for a person who is live and not a machine. What
// they may have is decided from their rows (runnerIdentity), never from the claims
// the bearer carries.
//
// Issuing asks more (issuing is true): the application must be on IAM_RUNNER_ISSUERS,
// and the grant behind the token must record a sign-in within runnerRecent. A token
// that is older than that, or whose grant records none, is answered
// insufficient_user_authentication with the max_age to sign in again within (RFC 9470),
// so a stolen access token, which outlives a sign-in by its own life, cannot mint a
// credential that outlives it by days. Listing and ending a credential only narrow, so
// any application of the platform's own may ask them, at any age.
func credentialRequester(c *zip.Ctx, db orm.DB, issuing bool) (*schema.User, *Claims, error) {
	ctx := c.Context()
	bearer := bearerToken(c)
	if bearer == "" {
		return nil, nil, tokenError(c, 401, "invalid_token", "present your own access token")
	}
	claims, err := verifyBearer(ctx, db, bearer)
	if errors.Is(err, errStoreUnavailable) {
		return nil, nil, tokenError(c, 503, "temporarily_unavailable", "")
	}
	if err != nil {
		return nil, nil, tokenError(c, 401, "invalid_token", "the access token is not valid")
	}
	if claims.Type != "" || claims.Act != nil || claims.Imp {
		return nil, nil, tokenError(c, 403, "access_denied", "present the access token of your own sign-in")
	}
	client, err := store.GetApplicationByClientId(ctx, db, claims.Azp)
	if err != nil {
		return nil, nil, tokenError(c, 500, "server_error", "")
	}
	if issuing && !runnerIssuer(client) {
		return nil, nil, tokenError(c, 403, "access_denied", "this application may not issue runner credentials")
	}
	if client == nil || !policy.IsSigningOwner(client.Owner) {
		return nil, nil, tokenError(c, 403, "access_denied", "this application may not manage runner credentials")
	}
	user, err := store.GetUserBySubject(ctx, db, claims.Subject)
	if err != nil {
		return nil, nil, tokenError(c, 500, "server_error", "")
	}
	if user == nil || user.IsDeleted || user.IsForbidden || user.Machine() {
		return nil, nil, tokenError(c, 403, "access_denied", "the access token names no account that may hold a runner credential")
	}
	if issuing {
		recent, err := signedInRecently(ctx, db, bearer, user, nowFunc())
		if err != nil {
			return nil, nil, tokenError(c, 500, "server_error", "")
		}
		if !recent {
			return nil, nil, demandSignIn(c, "a runner credential is issued")
		}
	}
	return user, claims, nil
}

// demandSignIn answers 401 insufficient_user_authentication with the max_age to sign in
// again within (RFC 9470): what an act that asks for a recent sign-in is refused with.
func demandSignIn(c *zip.Ctx, what string) error {
	c.SetHeader("WWW-Authenticate", `Bearer error="insufficient_user_authentication", error_description="sign in again", max_age="`+
		strconv.Itoa(int(runnerRecent.Seconds()))+`"`)
	return tokenError(c, 401, "insufficient_user_authentication", "sign in again: "+what+" within 10 minutes of a sign-in")
}

// signedInRecently reports whether the grant the access token bearer belongs to records
// a sign-in of user's within runnerRecent of now (Token.AuthTime). A token with no row,
// the row of another account, or a grant that records no sign-in is not recent.
func signedInRecently(ctx context.Context, db orm.DB, bearer string, user *schema.User, now time.Time) (bool, error) {
	row, err := store.GetTokenByAccessTokenHash(ctx, db, hashToken(bearer))
	if err != nil {
		return false, err
	}
	if row == nil || row.User != user.Owner+"/"+user.Name || row.AuthTime <= 0 {
		return false, nil
	}
	return now.Sub(time.Unix(row.AuthTime, 0)) <= runnerRecent, nil
}

// unprintable reports a control or format rune, which a label read in a terminal or a
// log must not carry.
func unprintable(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// runnerLimited is the 429 of the issue endpoint, with how long to wait.
func runnerLimited(c *zip.Ctx, wait time.Duration) error {
	c.SetHeader("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	return tokenError(c, 429, "rate_limited", "too many runner credentials; retry after the time Retry-After gives")
}

// runnerTrail is the audit row of one act on a credential: filed under the org it acts
// for, naming the person who did it and the credential, its kind, owner and client. It
// never holds the credential itself.
func runnerTrail(c *zip.Ctx, row *schema.RunnerCredential, action, actor string, status int, note string) *schema.AuditLog {
	object, _ := json.Marshal(map[string]string{
		"id": row.Name, "kind": row.Kind, "for": row.For, "client": row.Client, "note": note,
	})
	return &schema.AuditLog{
		Owner:        row.Org,
		Organization: row.Org,
		User:         actor,
		ClientIp:     httpx.ClientIP(c),
		Method:       c.Method(),
		RequestUri:   c.Path(),
		Action:       action,
		Object:       string(object),
		StatusCode:   status,
	}
}

// runnerAssertionClaims is the credential: an assertion whose subject is the row's id.
// It names no person and no owner, and carries no tokenType, so no verifier of IAM's
// own takes it as a bearer.
type runnerAssertionClaims struct {
	jwt.RegisteredClaims
	ClientId string `json:"client_id"`
}

// runnerAssertionFor signs the credential for row rid under iss with app's key, until
// until.
func runnerAssertionFor(ctx context.Context, db orm.DB, app *schema.Application, rid, iss string, now, until time.Time, at origin) (string, error) {
	signer, err := signerFor(ctx, db, app, iss, at)
	if err != nil {
		return "", err
	}
	jti, err := newOpaqueToken()
	if err != nil {
		return "", err
	}
	return signer.signTyped(runnerAssertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iss,
			Subject:   rid,
			Audience:  jwt.ClaimStrings{iss},
			ExpiresAt: jwt.NewNumericDate(until),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
		ClientId: app.ClientId,
	}, runnerCredentialTyp)
}

// runnerAssertion reports whether a jwt-bearer request presents a runner credential
// for this issuer (assertionOf).
func runnerAssertion(c *zip.Ctx) bool { return assertionOf(c, runnerCredentialTyp) }

// verifyRunnerCredential verifies raw as a credential IAM signed under iss: the one
// verification path (parseToken: a trusted kid, the closed algorithm list), `typ`
// runnerCredentialTyp, `iss` and `aud` both iss, an `exp` that has not passed, an
// `iat`, and a credential id as its subject. It returns the claims and the client id
// the credential was signed for. An access or id token never passes: neither carries
// the typ, and both carry a tokenType.
func verifyRunnerCredential(ctx context.Context, db orm.DB, raw, iss string) (*Claims, string, error) {
	tok, _, err := jwt.NewParser().ParseUnverified(raw, &jwt.RegisteredClaims{})
	if err != nil {
		return nil, "", err
	}
	if typ, _ := tok.Header["typ"].(string); !strings.EqualFold(typ, runnerCredentialTyp) {
		return nil, "", errNotRunnerCredential
	}
	claims, err := parseToken(ctx, db, raw, jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil {
		return nil, "", err
	}
	if !assertionIssuer(claims.Issuer, iss) || !slices.Contains(claims.Audience, claims.Issuer) {
		return nil, "", jwt.ErrTokenInvalidIssuer
	}
	if claims.TokenType != "" || claims.IssuedAt == nil || !validPrefixedID(claims.Subject, runnerIDPrefix) {
		return nil, "", errNotRunnerCredential
	}
	// The signature is checked above: the client the credential names is read from the
	// same payload.
	var named runnerAssertionClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &named); err != nil {
		return nil, "", err
	}
	return claims, named.ClientId, nil
}

// errNotRunnerCredential is a token that verifies but is not a runner credential.
var errNotRunnerCredential = errors.New("runner: not a runner credential")

// runnerAssertionGrant exchanges a runner credential for a fresh access token of its
// owner (RFC 7523): the person's subject, the one org it acts for (or their own orgs
// for a person's own credential), scope exactly `runner`, the Factory's client as
// audience and `azp`, the `hanzo_runner` marker, and a life of at most runnerAccessTTL
// that never passes the credential's own. The token is signed under the runner key and
// no other (runnerSigner). No client authenticates: the credential is the holder's
// proof, so it is read from the form body and nowhere else.
//
// Every exchange asks again whether the credential is live, whether its application
// still takes runner credentials, whether the person is live, not voided and has not
// changed their password since it was issued, and whether they still may have it for
// its owner (runnerIdentity). Each exchange is audited and stamps the credential's last
// use, in the one transaction that rechecks the revocation, so a credential ended
// before the exchange commits yields nothing; the refusal of one whose credential is
// known is audited too.
func runnerAssertionGrant(c *zip.Ctx, db orm.DB) error {
	ctx := c.Context()
	now := nowFunc()

	iss, err := tokenIssuer(c)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	raw := formOnly(c, "assertion")
	if raw == "" {
		return tokenError(c, 400, "invalid_request", "assertion is required in the form body")
	}
	claims, client, err := verifyRunnerCredential(ctx, db, raw, iss)
	if err != nil {
		return tokenError(c, 400, "invalid_grant", "the credential is invalid or expired")
	}
	row, err := store.GetRunnerCredential(ctx, db, claims.Subject)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	if row == nil || row.Client != client {
		return tokenError(c, 400, "invalid_grant", "the credential is unknown")
	}
	if !runnerExchanges.within("c:"+row.Name, now) {
		return tokenError(c, 429, "rate_limited", "too many exchanges of this credential")
	}
	refuse := func(why string) error {
		if runnerRefusals.within("c:"+row.Name, now) {
			store.Record(ctx, db, runnerTrail(c, row, schema.ActionRunnerExchange, row.User, http.StatusBadRequest, why))
		}
		return tokenError(c, 400, "invalid_grant", why)
	}
	until, err := time.Parse(time.RFC3339, row.Expires)
	if row.Revoked {
		return refuse(reasonRunnerRevoked)
	}
	if err != nil || !now.Before(until) {
		return refuse("the credential is expired")
	}
	app, err := store.GetApplicationByClientId(ctx, db, row.Client)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	if !runnerAllowed(app) || app.Owner != row.Owner {
		return refuse("the application takes no runner credential")
	}
	// What is asked is what the credential is: the application it is for, and runner.
	if r := resourceOf(c); r != "" && r != app.ClientId {
		return tokenError(c, 400, "invalid_target", "the credential is for another application")
	}
	if f := strings.Fields(param(c, "scope")); len(f) > 1 || (len(f) == 1 && f[0] != runnerScope) {
		return tokenError(c, 400, "invalid_scope", "a runner credential yields the scope runner and no other")
	}

	user, err := store.GetUserBySubject(ctx, db, row.Subject)
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	if user == nil || user.IsDeleted || user.IsForbidden || user.Machine() || subjectOf(user) != row.Subject {
		return refuse("the person the credential acts as is gone")
	}
	if user.Voids(claims.IssuedAt.Unix()) {
		return refuse("the person's sessions were voided after the credential was issued")
	}
	if passwordChangedSince(user, claims.IssuedAt.Unix()) {
		return refuse("the person changed their password after the credential was issued")
	}
	ttl := min(runnerAccessTTL, appTTL(app), until.Sub(now))
	if want := seconds(param(c, "lifetime")); want > 0 && want < ttl {
		ttl = want
	}
	signer, err := runnerSigner(ctx, db, iss)
	if errors.Is(err, ErrNoSigningCert) {
		return tokenError(c, 503, "temporarily_unavailable", runnerKeyNotMounted)
	}
	if errors.Is(err, errRunnerKeyAging) {
		return tokenError(c, 503, "temporarily_unavailable", runnerKeyAging)
	}
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	marker := RunnerMarker{For: row.For, Kind: row.Kind, ID: row.Name}
	access, err := signer.SignRunnerToken(identityOf(ctx, db, user), app, marker, ttl, now)
	if errors.Is(err, errRunnerOwner) {
		return refuse("the person may no longer hold the credential for its owner")
	}
	if err != nil {
		return mintError(c, err)
	}
	// A token whose record cannot be written is not released, and one whose credential
	// was ended meanwhile is not either: the use is stamped under the row's lock.
	entry := runnerTrail(c, row, schema.ActionRunnerExchange, row.User, http.StatusOK, "")
	err = db.RunInTransaction(ctx, func(tx orm.DB) error {
		cur, err := orm.GetForUpdate[schema.RunnerCredential](tx, row.Key().Encode())
		if err != nil {
			return err
		}
		if cur.Revoked {
			return errRunnerRevoked
		}
		cur.Used = now.UTC().Format(time.RFC3339)
		if err := cur.UpdateCtx(ctx); err != nil {
			return err
		}
		return store.Append(ctx, tx, entry)
	})
	if errors.Is(err, errRunnerRevoked) {
		return refuse(reasonRunnerRevoked)
	}
	if err != nil {
		return tokenError(c, 500, "server_error", "")
	}
	return c.JSON(200, tokenResponse{
		AccessToken: access,
		TokenType:   "Bearer",
		ExpiresIn:   int(ttl.Seconds()),
		Scope:       runnerScope,
	})
}

// errRunnerRevoked is a credential found ended under the lock that stamps its use.
var errRunnerRevoked = errors.New("runner: the credential is revoked")

// reasonRunnerRevoked is what an exchange of an ended credential is told.
const reasonRunnerRevoked = "the credential is revoked"

// passwordChangedSince reports whether the person changed their password at or after
// iat (Unix seconds, a credential's issue time): the same fail-closed second that
// User.Voids takes. A credential is the person's standing, and the one thing a person
// who fears a copied credential does is change their password.
func passwordChangedSince(u *schema.User, iat int64) bool {
	changed, err := time.Parse(time.RFC3339, u.LastChangePasswordTime)
	return err == nil && iat <= changed.Unix()
}
