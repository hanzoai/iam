// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package certs serves the IAM v2 CRUD surface for the `certs` entity: a
// signing / TLS certificate owner-scoped by (owner, name). Every operation is a
// typed zip handler over hanzoai/orm; the orm string key is "owner/name". Reads
// scope to one owner (organization); writes address one cert by its (owner,
// name) key.
package certs

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/internal/principal"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

// Pin says whether public may be written as the published key of a platform signing cert: it
// is the check the process makes against the key it holds (oidc.CheckPin), supplied by whoever
// mounts the routes because that check lives above this package.
type Pin func(cert *schema.Cert, public string) error

// Handler binds the certs operations to one orm store.
type Handler struct {
	db  orm.DB
	pin Pin
}

//go:generate go run zap-proto.io/zip/cmd/zipdoc

// Route registers the certs CRUD routes on app against db. The method carries
// the verb and the path carries the row's (owner, name) key, so the URL is what
// addresses a cert. zip binds path segments above the body, and the create/update
// body is the schema.Cert row itself — so the HTTP contract and the stored entity
// never drift, and a body naming a different cert cannot move the write off the
// one the URL named.
func Route(app *zip.Group, db orm.DB, pin Pin) {
	h := &Handler{db: db, pin: pin}
	app.Get("/v1/iam/certs", h.List, zip.WithTags("certs"))
	app.Post("/v1/iam/certs", h.Create, zip.WithTags("certs"))
	app.Get("/v1/iam/certs/:owner/:name", h.Get, zip.WithTags("certs"))
	app.Put("/v1/iam/certs/:owner/:name", h.Update, zip.WithTags("certs"))
	app.Delete("/v1/iam/certs/:owner/:name", h.Delete, zip.WithTags("certs"))
}

// Ref addresses one cert by its owner-scoped natural key.
type Ref struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

// ListInput scopes a listing to one owner (organization).
type ListInput struct {
	Owner string `json:"owner"`
}

// ListOutput is the owner-scoped page of certs.
type ListOutput struct {
	Certs []*schema.Cert `json:"certs"`
	Total int            `json:"total"`
}

// DeleteOutput reports the delete result.
type DeleteOutput struct {
	Deleted bool `json:"deleted"`
}

// key builds the orm string key from the (owner, name) natural key.
func key(owner, name string) string { return owner + "/" + name }

// List returns your organization's signing certificates, newest first — the keys
// the tokens your applications verify are signed with. Private key material is
// masked.
//
// You see your own organization's certificates and no one else's; which
// organization that is comes from your credentials, not from the request, so a
// query parameter can never widen the listing.
func (h *Handler) List(ctx context.Context, in *ListInput) (*ListOutput, error) {
	owner, err := principal.Scope(ctx, in.Owner)
	if err != nil {
		return nil, err
	}
	q := orm.TypedQuery[schema.Cert](h.db)
	if owner != "" {
		q = q.Filter("owner", owner)
	}
	certs, err := q.Order("-createdTime").GetAll(ctx)
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	out := make([]*schema.Cert, len(certs))
	for i, c := range certs {
		out[i] = c.Mask()
	}
	return &ListOutput{Certs: out, Total: len(out)}, nil
}

// Get returns one signing certificate — its algorithm, its validity window and
// its public half. The private key is masked.
func (h *Handler) Get(ctx context.Context, in *Ref) (*schema.Cert, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	cert, err := orm.Get[schema.Cert](h.db, key(in.Owner, in.Name))
	if err == nil {
		return cert.Mask(), nil
	}
	if !errors.Is(err, orm.ErrNotFound) {
		return nil, mapErr(err)
	}

	// A PLATFORM SIGNING CERT IS ADDRESSED BY NAME, and that is one rule rather
	// than two. The JWKS publishes a cert, and issueTokens signs with it, through
	// store.GetSigningCert — which searches the reserved owners in order and does
	// not care which of them holds the row. Only this read insisted on an exact
	// owner, so the two could disagree about a cert that plainly exists, and they
	// did: cert-hanzo was live in the JWKS while GET certs/get?owner=admin
	// answered 404, because the surviving row sat under the other reserved owner.
	//
	// ai bootstraps by reading its application and then that application's cert
	// (object/auth_config.go), so the miss left the process unable to establish
	// the key every bearer is validated against — api.hanzo.ai answered 503 to
	// every authenticated request while the key it needed was being served, one
	// route away, to anyone who asked.
	//
	// Scoped, not widened: this only fires for a RESERVED owner, so a tenant
	// asking for its own org's cert still gets that org's row or nothing, and a
	// tenant can no more reach a platform key than before. Masked like the exact
	// hit — Mask blanks PrivateKey — so what crosses is the public half the JWKS
	// already publishes.
	if !policy.IsSigningOwner(in.Owner) {
		return nil, mapErr(err)
	}
	signing, serr := store.GetSigningCert(ctx, h.db, in.Name)
	if serr != nil {
		return nil, mapErr(serr)
	}
	if signing == nil {
		return nil, mapErr(err)
	}
	return signing.Mask(), nil
}

// Create adds a signing certificate your applications can verify tokens against
// — the call you make to stage the next one before a rotation. A name already
// used in your organization is refused.
//
// It registers the certificate's IDENTITY: its name (which is the JWKS `kid`),
// its algorithm, its expiry. Key material does not travel this way and cannot:
// the private key is not part of the Cert's JSON, so it is neither served here
// nor accepted here. It is supplied to the process by the deployment, under the
// name registered here (internal/keyring). Staging a rotation is therefore two
// halves — this call names the key, and the deployment provides it.
//
// A cert created with scope "tenant" is the one exception, and it is the
// organization's own: IAM generates its key pair, keeps the private half in the
// deployment's tenant key vault and stores the public half, so the organization's
// applications can sign with a key no platform verifier trusts. It is published
// only in the organization's own key set, under the organization's own issuer.
// Send a lowercase name and, optionally, expireInYears; any key material in the
// request is refused. Its name may not be one a platform signing cert holds.
func (h *Handler) Create(ctx context.Context, in *schema.Cert) (*schema.Cert, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	if in.Scope == schema.CertTenant {
		return h.createTenant(ctx, in)
	}
	// Non-SSL signing certs default to post-quantum MLDSA65 (FIPS 204).
	// Legacy classical algorithms (RSA/ECDSA) are refused unless explicitly
	// opted in with LegacyInterop: true.
	if !strings.EqualFold(in.Type, "SSL") {
		if alg := strings.TrimSpace(in.CryptoAlgorithm); alg != "" &&
			schema.IsLegacyClassicalAlgorithm(alg) && !in.LegacyInterop {
			return nil, zip.ErrBadRequest(
				"legacy classical signing algorithm " + alg +
					" requires explicit legacyInterop: true opt-in; use MLDSA65 (default)",
			)
		}
	}
	// A platform cert never takes a name an organization's cert signs under, whatever its case.
	if policy.IsSigningOwner(in.Owner) {
		taken, err := store.TenantKidTaken(ctx, h.db, in.Name)
		if err != nil {
			return nil, zip.ErrInternal(err.Error())
		}
		if taken {
			return nil, zip.ErrConflict("that name is an organization's tenant cert's; choose another")
		}
	}
	switch _, err := orm.Get[schema.Cert](h.db, key(in.Owner, in.Name)); {
	case err == nil:
		return nil, zip.ErrConflict("cert already exists")
	case !errors.Is(err, orm.ErrNotFound):
		return nil, zip.ErrInternal(err.Error())
	}

	// orm.New binds the store and applies defaults; overlay the decoded row,
	// then restore the bound Model so its db handle survives the assignment.
	cert := orm.New[schema.Cert](h.db)
	model := cert.Model
	*cert = *in
	cert.Model = model
	if !strings.EqualFold(cert.Type, "SSL") && strings.TrimSpace(cert.CryptoAlgorithm) == "" {
		// The registered form: an AKP JWK that signs `ML-DSA-65`. A row that states
		// another type keeps the first spelling's name, which goes with the classical certs.
		if cert.Type == "" || cert.Type == schema.CertTypeJWK {
			cert.Type, cert.CryptoAlgorithm = schema.CertTypeJWK, schema.AlgJOSEMLDSA65
		} else {
			cert.CryptoAlgorithm = schema.AlgMLDSA65
		}
	}
	if cert.CreatedTime == "" {
		cert.CreatedTime = time.Now().UTC().Format(time.RFC3339)
	}
	cert.SetId(key(in.Owner, in.Name))
	if err := h.pinRefused(cert, cert.Certificate); err != nil {
		return nil, err
	}
	generate := wantsPlatformKey(cert)
	if generate && !keyring.Addressable(cert.Name) {
		return nil, zip.ErrBadRequest("a cert's name is letters, digits, dash, underscore and dot")
	}
	// The row is claimed first and only the claimant goes on: the name is taken once, so a retry
	// or a second replica never makes a second key for it, and a key that cannot be stored
	// leaves no row.
	if err := h.insert(ctx, cert); err != nil {
		return nil, err
	}
	if !generate {
		return cert, nil
	}
	pub, err := generatePlatformKey(ctx, cert)
	if err != nil {
		_ = cert.DeleteCtx(context.WithoutCancel(ctx))
		return nil, err
	}
	// The public half is answered and not stored: a row that publishes it before a pod mounts
	// the key is a kid every pod must be able to sign under, and one that restarts before the
	// key reaches it refuses to start. The row publishes once a pod holds the key, and the
	// seed pins the declared public half on a pod that holds it.
	cert.Certificate = pub
	return cert, nil
}

// insert adds a new cert row and refuses a name already held: the orm's Create is an upsert, and
// a create must never replace a row.
func (h *Handler) insert(ctx context.Context, cert *schema.Cert) error {
	now := time.Now()
	cert.CreatedAt, cert.UpdatedAt = now, now
	if err := orm.SerializeFields(cert); err != nil {
		return zip.ErrInternal(err.Error())
	}
	switch created, err := h.db.CreateIfAbsent(ctx, cert.Key(), cert); {
	case err != nil:
		return zip.ErrInternal(err.Error())
	case !created:
		return zip.ErrConflict("cert already exists")
	}
	return nil
}

// wantsPlatformKey reports whether a new platform ML-DSA-65 signing cert is to be given a key by
// IAM: the request brought none, the host installed a Vault and nothing is mounted for the name.
// A cert created with a public key, or with a key already mounted, is only registered.
func wantsPlatformKey(cert *schema.Cert) bool {
	return policy.IsSigningOwner(cert.Owner) && !strings.EqualFold(cert.Type, "SSL") &&
		cert.CryptoAlgorithm == policy.AlgMLDSA65 && strings.TrimSpace(cert.Certificate) == "" &&
		keyring.HasVault() && !keyring.Holds(cert.Name)
}

// generatePlatformKey makes the key of a platform cert, stores the private half through the Vault
// (KMS) and returns the public half. It does not read the key back: the operator delivers it from
// KMS to the mount, where every pod reads it.
func generatePlatformKey(ctx context.Context, cert *schema.Cert) (string, error) {
	priv, pub, _, err := generateTenantKey(cert.Name, 1)
	if err != nil {
		return "", zip.ErrInternal("generate the key")
	}
	switch err := keyring.PutPlatform(ctx, cert.Owner, cert.Name, priv); {
	case errors.Is(err, keyring.ErrExists):
		return "", zip.ErrConflict("a key is already held for that name")
	case err != nil:
		return "", zip.Errorf(http.StatusBadGateway, "the key vault refused the key")
	}
	return pub, nil
}

// pinRefused answers a write of a platform cert's public key that is not the key this process
// holds for it. It is the same check the seed makes, so the API cannot write a pin the seed
// would refuse. A key that is not mounted here is as refused as one that disagrees: nothing
// would stop a pod that holds another from refusing to start over it.
func (h *Handler) pinRefused(cert *schema.Cert, public string) error {
	if h.pin == nil {
		return zip.ErrInternal("this handler has no way to check a cert's public key")
	}
	if err := h.pin(cert, public); err != nil {
		return zip.ErrConflict(err.Error())
	}
	return nil
}

// Update changes a signing certificate's settings. What it is called does not
// change, and neither does when it was added.
//
// A PUT here is a METADATA edit — display name, expiry, provider. It overlays
// only the fields the request actually SET onto the loaded row: a field the JSON
// omits (or leaves at its zero value) keeps what the row holds, rather than
// blanking it. That is load-bearing, not a nicety. A read serves the public
// Certificate (Mask hides only PrivateKey and AccessSecret), so a client that
// reads a cert, changes one field, and writes it back sends the masked halves
// empty and every other field it did not touch at its zero value — and the old
// full-struct overlay wrote all of those blanks back. Blanking CryptoAlgorithm
// alone drops the cert from the JWKS (oidc.Publishes turns false), so every
// token under its `kid` stops verifying; blanking Provider/Account/ExpireTime
// breaks ACME renewal and expiry — all from a request that only meant to rename
// it. Absent-or-zero means "unchanged", so the deployment (key) and a rotation
// (cert) remain the only way key or published material changes; the metadata API
// cannot clear it.
//
// The overlay is generic — it copies every set field, so a field nobody has added
// yet is carried without a line here — and leaves three things the request may
// not move: the bound Model (id, createdAt, key, snapshot), the natural key
// (owner/name address the row, they do not mutate it), and the creation stamp.
func (h *Handler) Update(ctx context.Context, in *schema.Cert) (*schema.Cert, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	cert, err := orm.Get[schema.Cert](h.db, key(in.Owner, in.Name))
	if err != nil {
		return nil, mapErr(err)
	}
	// A cert is a tenant cert only by being created as one, and stays what it was
	// made: its key pair, algorithm and scope never change, only its display name.
	if in.Scope == schema.CertTenant && !cert.Tenant() {
		return nil, zip.ErrBadRequest("a tenant cert is created as one")
	}
	if cert.Tenant() {
		if in.DisplayName != "" {
			cert.DisplayName = in.DisplayName
		}
		if err := cert.UpdateCtx(ctx); err != nil {
			return nil, zip.ErrInternal(err.Error())
		}
		return cert.Mask(), nil
	}
	// Refuse setting or switching a signing cert to a legacy classical algorithm
	// unless LegacyInterop is explicitly enabled (either on the existing row or
	// in this update). Metadata-only PUTs that omit CryptoAlgorithm are unaffected.
	if !strings.EqualFold(cert.Type, "SSL") && !strings.EqualFold(in.Type, "SSL") {
		if alg := strings.TrimSpace(in.CryptoAlgorithm); alg != "" &&
			schema.IsLegacyClassicalAlgorithm(alg) && !in.LegacyInterop && !cert.LegacyInterop {
			return nil, zip.ErrBadRequest(
				"legacy classical signing algorithm " + alg +
					" requires explicit legacyInterop: true opt-in; use MLDSA65 (default)",
			)
		}
	}
	// What a cert is does not change by a PUT: a signing cert turned into a TLS one leaves the key
	// set while it still signs, and a rotation is a new cert.
	if in.Type != "" && !strings.EqualFold(in.Type, cert.Type) {
		return nil, zip.ErrBadRequest("a cert's type is set when it is created")
	}
	if alg := strings.TrimSpace(in.CryptoAlgorithm); alg != "" && alg != cert.CryptoAlgorithm {
		return nil, zip.ErrBadRequest("a cert's algorithm is set when it is created")
	}
	// A delegation key that becomes a JWT one is published to every verifier.
	if in.Scope != "" && in.Scope != cert.Scope {
		return nil, zip.ErrBadRequest("a cert's scope is set when it is created")
	}
	if in.Certificate != "" && in.Certificate != cert.Certificate {
		if err := h.pinRefused(cert, in.Certificate); err != nil {
			return nil, err
		}
	}
	dst := reflect.ValueOf(cert).Elem()
	src := reflect.ValueOf(in).Elem()
	fields := src.Type()
	for i := 0; i < fields.NumField(); i++ {
		f := fields.Field(i)
		// The embedded Model and the creation stamp are the row's identity, not its
		// settings; the addressing key is set explicitly below. Everything else is
		// overlaid only when the request set it.
		if f.Anonymous || f.Name == "CreatedTime" || f.Name == "Owner" || f.Name == "Name" {
			continue
		}
		if v := src.Field(i); !v.IsZero() && dst.Field(i).CanSet() {
			dst.Field(i).Set(v)
		}
	}
	if err := cert.UpdateCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return cert, nil
}

// Delete removes a signing certificate. Tokens signed with it can no longer be
// verified, so retire it only once nothing is still presenting them.
func (h *Handler) Delete(ctx context.Context, in *Ref) (*DeleteOutput, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	cert, err := orm.Get[schema.Cert](h.db, key(in.Owner, in.Name))
	if err != nil {
		return nil, mapErr(err)
	}
	// An application that names a cert has nothing to sign with once the row is gone, and
	// answers 500 at its token endpoint. The row stays while one does: an organization's
	// own cert is named by its own applications, a platform cert by any.
	apps, err := orm.TypedQuery[schema.Application](h.db).Filter("Cert=", in.Name).GetAll(ctx)
	if err != nil && !errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrInternal(err.Error())
	}
	for _, a := range apps {
		if a == nil || (cert.Tenant() && a.Owner != in.Owner) {
			continue
		}
		return nil, zip.ErrConflict("application " + a.Owner + "/" + a.Name + " names this cert: move it first")
	}
	if err := cert.DeleteCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	// A tenant cert's key goes with its row. With no Vault installed there is no
	// key to forget.
	if cert.Tenant() {
		if err := keyring.DropTenant(ctx, cert.Owner, cert.Name); err != nil && !errors.Is(err, keyring.ErrNoVault) {
			return nil, zip.ErrInternal("the cert is removed; its key is still held by the vault")
		}
	}
	return &DeleteOutput{Deleted: true}, nil
}

// mapErr translates an orm lookup error into the matching HTTP status.
func mapErr(err error) error {
	if errors.Is(err, orm.ErrNotFound) {
		return zip.ErrNotFound("cert not found")
	}
	return zip.ErrInternal(err.Error())
}
