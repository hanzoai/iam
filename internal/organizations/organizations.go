// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package organizations implements the IAM v2 organization resource as typed
// zip handlers over hanzoai/orm. The entity is owner-scoped: the (owner, name)
// pair is the natural key, so reads, updates, and deletes resolve a row by that
// pair rather than by the orm surrogate id.
package organizations

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/authz"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const orgBase = "/v1/iam/organizations"

//go:generate go run zap-proto.io/zip/cmd/zipdoc

// Route registers the organization CRUD surface on app, backed by db.
func Route(app *zip.Group, db orm.DB) {
	NewOrganizationAPI(db).route(app)
}

// OrganizationAPI serves CRUD for the organization entity over a single
// orm.DB. It is transport-only: credential hashing, password-type
// sanitisation, and signin-throttle clamping are policy concerns applied by the
// caller before Create/Update — never braided into persistence here.
type OrganizationAPI struct {
	DB orm.DB
}

// NewOrganizationAPI binds the handlers to a store.
func NewOrganizationAPI(db orm.DB) *OrganizationAPI {
	return &OrganizationAPI{DB: db}
}

// route registers the organization routes on app. The collection is orgBase and
// one organization is orgBase/{owner}/{name} — the natural key IS the address,
// so the method carries the verb and the URL says which row. Every handler
// validates its key and fails 400 if it is absent, so a missing selector is
// loud, never a silent full-table action.
func (h *OrganizationAPI) route(app *zip.Group) {
	app = app.Group("")
	app.Post(orgBase, h.Create,
		zip.WithOperationID("createOrganization"), zip.WithTags("organizations"))
	app.Get(orgBase, h.List,
		zip.WithOperationID("listOrganizations"), zip.WithTags("organizations"))
	app.Post(orgBase+"/avatar", h.SetAvatar,
		zip.WithOperationID("setOrganizationAvatar"), zip.WithTags("organizations"))
	app.Post(orgBase+"/profile", h.SetProfile,
		zip.WithOperationID("setOrganizationProfile"), zip.WithTags("organizations"))
	app.Get(orgBase+"/:owner/:name", h.Get,
		zip.WithOperationID("getOrganization"), zip.WithTags("organizations"))
	app.Put(orgBase+"/:owner/:name", h.Update,
		zip.WithOperationID("updateOrganization"), zip.WithTags("organizations"))
	app.Delete(orgBase+"/:owner/:name", h.Delete,
		zip.WithOperationID("deleteOrganization"), zip.WithTags("organizations"))
	app.Get(orgBase+"/tombstones/:owner/:name", h.Tombstone,
		zip.WithOperationID("getOrganizationTombstone"), zip.WithTags("organizations"))
	app.Delete(orgBase+"/tombstones/:owner/:name", h.Release,
		zip.WithOperationID("releaseOrganizationName"), zip.WithTags("organizations"))
}

// CreateOrganizationInput carries the full organization as the request body.
type CreateOrganizationInput struct {
	schema.Organization
}

// UpdateOrganizationInput carries the desired organization state; its Owner and
// Name select the row to overwrite.
type UpdateOrganizationInput struct {
	schema.Organization
}

// GetOrganizationInput selects a single organization by natural key.
type GetOrganizationInput struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

// SetAvatarInput selects an organization by natural key and carries how it is to
// appear. Sending both halves empty clears the mark.
type SetAvatarInput struct {
	Owner  string `json:"owner"`
	Name   string `json:"name"`
	Avatar string `json:"avatar" url:"-"`
	Emoji  string `json:"emoji" url:"-"`
}

// SetProfileInput selects an organization by natural key and carries the fields
// a person edits on a profile form. Every one is a POINTER: absent means leave
// it alone, and "" means clear it — a distinction the plain string cannot make,
// and the whole reason a partial write needs its own shape.
type SetProfileInput struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`

	DisplayName *string `json:"displayName"`
	WebsiteUrl  *string `json:"websiteUrl"`
	Favicon     *string `json:"favicon"`
}

// DeleteOrganizationInput selects the organization to remove by natural key.
type DeleteOrganizationInput struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

// DeleteOrganizationOutput reports whether a row was removed.
type DeleteOrganizationOutput struct {
	Affected bool `json:"affected"`
}

// Create makes a new organization — the account your users, applications, roles,
// projects and workspaces are all named inside. It is the first write in a new
// tenant, and a name already in use is refused rather than taken over.
func (h *OrganizationAPI) Create(ctx context.Context, in *CreateOrganizationInput) (*schema.Organization, error) {
	org := in.Organization
	if org.Owner == "" || org.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	// An organization is filed under the admin owner. The NAME is the tenant
	// identity; the owner half is the registry the row lives in, which is why the
	// signup converge writes it, the list here reads it, store.GetOrganizationByName
	// resolves a name within it, and authz decides an organization write on its
	// reserved-owner branch. Filed anywhere else, a row would carry a name the rest
	// of the system already answers with another row — so the owner is a value with
	// one legal setting rather than a choice.
	//
	// It is REFUSED rather than quietly corrected: the authorizer decides on this
	// same decoded value, so the row written has to be the row authorized. Pinning
	// it after that decision would authorize one owner and write another.
	if org.Owner != policy.AdminOrg {
		return nil, zip.ErrBadRequest("an organization is filed under the " + policy.AdminOrg + " owner")
	}
	// The name is a tenant key everywhere, compared byte for byte: lowercase ASCII
	// in the shape every person-facing path produces, and never a held one.
	if schema.OrgName(org.Name) != nil {
		return nil, zip.ErrBadRequest("an organization name is lowercase letters, digits and inner hyphens")
	}
	if err := schema.Delimited(org.Name); err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	if schema.ReservedSlug(org.Name) {
		return nil, zip.ErrBadRequest("\"" + org.Name + "\" is reserved")
	}
	// A well-known company's organization is the platform's to open, for that company.
	if schema.CompanySlug(org.Name) && !authz.IsSuper(ctx) {
		return nil, zip.ErrBadRequest("\"" + org.Name + "\" is reserved for the company of that name")
	}
	display, err := schema.OrgDisplayName(org.DisplayName)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	org.DisplayName = display
	switch _, err := h.find(org.Owner, org.Name); {
	case err == nil:
		return nil, zip.ErrConflict("organization already exists")
	case errors.Is(err, orm.ErrNotFound):
		// free to create
	default:
		return nil, zip.ErrInternal(err.Error())
	}
	// Accounts, memberships, keys, invitations and the rest name their org by name,
	// and nothing checks that the org exists, so rows a removed org of this name
	// left behind would come with the new one. The name is not free until they are
	// gone.
	switch held, err := store.OrgHeld(ctx, h.DB, org.Name); {
	case err != nil:
		return nil, zip.ErrInternal(err.Error())
	case held:
		// The same answer a standing org draws: whether a name was ever used is not
		// the caller's to learn.
		return nil, zip.ErrConflict("organization already exists")
	}

	entity := orm.New[schema.Organization](h.DB)
	model := entity.Model // keep orm binding (db handle, key) across the overlay
	*entity = org
	entity.Model = model
	// Which organizations are the platform's own is the seed's to say
	// (internal/seed markPlatformOrgs), and nobody else's: a create never makes one.
	entity.Platform = false
	if entity.CreatedTime == "" {
		entity.CreatedTime = time.Now().UTC().Format(time.RFC3339)
	}
	// The natural key IS the key, the way every sibling writer states it. The store
	// keys a row by this string, so one (owner, name) is one row by construction
	// rather than by a check that has to be run first.
	entity.SetId(org.Owner + "/" + org.Name)
	// The lookup above answers the common case; this insert is what decides.
	created, err := store.InsertOrganization(ctx, h.DB, entity)
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	if !created {
		return nil, zip.ErrConflict("organization already exists")
	}
	return entity.Mask(), nil
}

// Get returns one organization: its display, its defaults and the sign-in rules
// everyone in it inherits.
func (h *OrganizationAPI) Get(ctx context.Context, in *GetOrganizationInput) (*schema.Organization, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	org, err := h.find(in.Owner, in.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("organization not found")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return org.Mask(), nil
}

// Update changes an organization's display, its defaults and the sign-in rules
// everyone in it inherits. Which organization it is does not change, and neither
// does when it was created.
func (h *OrganizationAPI) Update(ctx context.Context, in *UpdateOrganizationInput) (*schema.Organization, error) {
	desired := in.Organization
	if desired.Owner == "" || desired.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	display, err := schema.OrgDisplayName(desired.DisplayName)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	desired.DisplayName = display
	existing, err := h.find(desired.Owner, desired.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("organization not found")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}

	model := existing.Model // orm key + pre-update snapshot for the diff hooks
	created, platform := existing.CreatedTime, existing.Platform
	*existing = desired
	existing.Model = model
	existing.Platform = platform // the seed's flag; an update keeps what is stored
	if existing.CreatedTime == "" {
		existing.CreatedTime = created
	}
	if err := existing.UpdateCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return existing.Mask(), nil
}

// SetAvatar changes how an organization appears across Hanzo: the square mark
// beside its name, as an uploaded image or as a single emoji. Sending an image
// clears the emoji and sending an emoji clears the image — an organization has
// one mark, not a preference order — and sending neither clears both, which is
// how it goes back to being drawn as its initial.
//
// An image is an https link or the bytes inline as a data URL, up to 96 KiB.
// Anyone who administers the organization may set this; it is not reserved to
// the platform.
//
// It writes the two fields onto the stored row and touches nothing else, which
// update cannot do: update replaces the whole record, and a record read back
// first arrives masked, so a read-modify-write through it would persist the mask
// over the organization's own credential settings.
func (h *OrganizationAPI) SetAvatar(ctx context.Context, in *SetAvatarInput) (*schema.Organization, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	mark, err := schema.MarkOf(in.Avatar, in.Emoji)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	org, err := h.find(in.Owner, in.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("organization not found")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	org.Avatar, org.Emoji = mark.Avatar, mark.Emoji
	if err := org.UpdateCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return org.Mask(), nil
}

// SetProfile changes how an organization reads: its display name, its website
// and its favicon.
//
// IT EXISTS FOR THE REASON SetAvatar DOES, and the reason is worth stating
// because the obvious alternative is a trap. Update REPLACES the whole record,
// so a caller that wants to change one field has to send every other field
// back — and a record read back first arrives MASKED, so the read half of that
// read-modify-write hands you "***" for the master password and the salt, and
// the write half stores it. Renaming an organization through Update therefore
// costs it its credential settings; sending only the new name costs it
// everything else. Neither is a rename.
//
// So this writes the fields it names and touches nothing else. A nil pointer is
// not sent and not changed; an empty string is sent and clears the field.
func (h *OrganizationAPI) SetProfile(ctx context.Context, in *SetProfileInput) (*schema.Organization, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	org, err := h.find(in.Owner, in.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("organization not found")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	if in.DisplayName != nil {
		display, err := schema.OrgDisplayName(*in.DisplayName)
		if err != nil {
			return nil, zip.ErrBadRequest(err.Error())
		}
		org.DisplayName = display
	}
	if in.WebsiteUrl != nil {
		org.WebsiteUrl = *in.WebsiteUrl
	}
	if in.Favicon != nil {
		org.Favicon = *in.Favicon
	}
	if err := org.UpdateCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return org.Mask(), nil
}

// Delete removes an organization and everything named inside it. There is no
// undo, and every session issued under it stops working.
//
// The built-in admin organization cannot be deleted — losing it would leave the
// account with no way back in.
func (h *OrganizationAPI) Delete(ctx context.Context, in *DeleteOrganizationInput) (*DeleteOrganizationOutput, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	if in.Name == policy.AdminOrg {
		return nil, zip.ErrForbidden("the built-in admin organization cannot be deleted")
	}
	existing, err := h.find(in.Owner, in.Name)
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("organization not found")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	// A reserved org and one the seed declares hold the platform's own people,
	// keys and applications, and the seed restores only the org row. The org's own
	// admins and the org-capable consoles may run it; only a SuperAdmin removes it.
	if (policy.IsReservedOrg(existing.Name) || existing.Platform) && !authz.IsSuper(ctx) {
		return nil, zip.ErrForbidden("the platform's own organizations are deleted by a SuperAdmin only")
	}
	// An org whose people still live in it is not removed: its name would be free
	// with them filed under it. They are moved or deleted first.
	switch accounts, err := store.OrgAccounts(ctx, h.DB, existing.Name); {
	case err != nil:
		return nil, zip.ErrInternal(err.Error())
	case len(accounts) > 0:
		return nil, zip.ErrConflict(fmt.Sprintf("the organization still holds %d accounts; move or delete them first", len(accounts)))
	}
	// Nor while one of the platform's own applications serves it: the seed would
	// restore that application pointing at whoever takes the name next.
	switch apps, err := store.PlatformAppsServing(ctx, h.DB, existing.Name); {
	case err != nil:
		return nil, zip.ErrInternal(err.Error())
	case len(apps) > 0:
		return nil, zip.ErrConflict(fmt.Sprintf("the platform application %s/%s serves this organization; a SuperAdmin re-points it first", apps[0].Owner, apps[0].Name))
	}
	// Another org's application loses its link to this org's providers first, in
	// one transaction. One the row hooks refuse to write keeps it and nothing is
	// written, the tombstone included; the org stays until that application is
	// corrected and the delete is asked again.
	if err := store.UnlinkProviders(ctx, h.DB, existing.Name); err != nil {
		if errors.Is(err, schema.ErrScopeName) || errors.Is(err, schema.ErrUnconfined) {
			return nil, zip.ErrConflict(err.Error())
		}
		return nil, zip.ErrInternal(err.Error())
	}
	// An org that was founded, or that anything is keyed by, leaves a tombstone:
	// its name is never free again, not even between these writes. One that was
	// created and never founded, with nothing keyed by it — the org cloud removes
	// when its owner could not be recorded — was never anybody's, and leaves none,
	// so a refused founding cannot use up a name. The tombstone goes first, the rows
	// that name the org next and the org row last, so a failure part way leaves the
	// org in place for a retry.
	left, err := store.OrgRemains(ctx, h.DB, existing.Name)
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	if existing.Founder != "" || len(left) > 0 {
		if err := store.BuryOrg(ctx, h.DB, existing); err != nil {
			return nil, zip.ErrInternal(err.Error())
		}
	}
	if err := store.ForgetOrg(ctx, h.DB, existing.Name); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	if err := existing.DeleteCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return &DeleteOrganizationOutput{Affected: true}, nil
}

// ReleaseInput names the deleted organization whose name is to be released.
type ReleaseInput struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

// ReleaseOutput reports whether the name was released.
type ReleaseOutput struct {
	Released bool `json:"released"`
}

// Tombstone returns what holds a deleted organization's name: when it was deleted
// and who founded it. A SuperAdmin reads it before deciding to release the name.
func (h *OrganizationAPI) Tombstone(ctx context.Context, in *ReleaseInput) (*schema.Tombstone, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	if !authz.IsSuper(ctx) {
		return nil, zip.ErrForbidden("a deleted organization's tombstone is read by a SuperAdmin only")
	}
	dead, err := orm.TypedQuery[schema.Tombstone](h.DB).Filter("Owner=", in.Owner).Filter("Name=", in.Name).First()
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("no deleted organization holds that name")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return dead, nil
}

// Release frees the name of a deleted organization so it can be founded again.
// Deleting an organization leaves its name held, because every service keys a
// tenant by that name; releasing it is a SuperAdmin's decision, recorded on the
// audit trail, and it is refused while anything IAM keeps is still keyed by the
// name. Everything else keyed by it across the estate must be purged first.
func (h *OrganizationAPI) Release(ctx context.Context, in *ReleaseInput) (*ReleaseOutput, error) {
	if in.Owner == "" || in.Name == "" {
		return nil, zip.ErrBadRequest("owner and name are required")
	}
	if !authz.IsSuper(ctx) {
		return nil, zip.ErrForbidden("a deleted organization's name is released by a SuperAdmin only")
	}
	dead, err := orm.TypedQuery[schema.Tombstone](h.DB).Filter("Owner=", in.Owner).Filter("Name=", in.Name).First()
	if errors.Is(err, orm.ErrNotFound) {
		return nil, zip.ErrNotFound("no deleted organization holds that name")
	}
	if err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	switch left, err := store.OrgRemains(ctx, h.DB, in.Name); {
	case err != nil:
		return nil, zip.ErrInternal(err.Error())
	case len(left) > 0:
		return nil, zip.ErrConflict("still keyed by this name: " + strings.Join(left, ", "))
	}
	if err := dead.DeleteCtx(ctx); err != nil {
		return nil, zip.ErrInternal(err.Error())
	}
	return &ReleaseOutput{Released: true}, nil
}

// find resolves an organization by its (owner, name) natural key. The error is
// orm.ErrNotFound when no row matches.
func (h *OrganizationAPI) find(owner, name string) (*schema.Organization, error) {
	return orm.TypedQuery[schema.Organization](h.DB).
		Filter("Owner=", owner).
		Filter("Name=", name).
		First()
}
