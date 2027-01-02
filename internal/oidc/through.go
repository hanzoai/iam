// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"

	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/mfa/factor"
	"hanzo.ai/iam/internal/otp"
	"hanzo.ai/iam/pkg/schema"
)

// A person signs in to an application through somebody's page. When the application is
// one of the platform's own the page is ours. When it is not, the page, or a server
// behind it, may be its owner's: it is handed what the person types and holds what IAM
// answers. So what IAM issues for a sign-in through such an application is good for that
// application and nothing else:
//
//   - the answer is its authorization code, redeemed at the token endpoint on that
//     application's proof. No session at IAM comes with it, and no device is approved
//   - a one-time code asked for through it signs in there alone
//   - a sign-in held for a second factor finishes through the application it began
//     through, on codes of the same kind
//   - what the account itself still owes, a first factor or a new password, is set up
//     at IAM, for whoever holds that step holds the account ([OwesSetup])
//
// A password has no such mark: whoever holds one can present it through any application,
// and nothing here tells where it was typed. A code says who asked for it, in the mail
// that carries it, and is refused anywhere else.

// Foreign reports whether app is somebody's other than the platform's. No application at
// all is IAM's own page.
func Foreign(app *schema.Application) bool { return app != nil && !app.Platform }

// CodePurpose is what a one-time code asked for through app is good for: anything
// (otp.PurposeCode) when the application is the platform's, else signing in to that
// application.
func CodePurpose(app *schema.Application) string {
	if Foreign(app) {
		return otp.PurposeApp + app.ClientId
	}
	return otp.PurposeCode
}

// purposeKey holds, on a request, the purpose of the sign-in it makes.
const purposeKey = "iam.purpose"

// Through records the application this request signs a person in through, so that
// whatever Gate holds of it finishes there.
func Through(c *zip.Ctx, app *schema.Application) { c.Fiber().Locals(purposeKey, CodePurpose(app)) }

func purposeOf(c *zip.Ctx) string {
	p, _ := c.Fiber().Locals(purposeKey).(string)
	return p
}

// OnlyCode refuses a request for anything but an authorization code through such an
// application.
const OnlyCode = "this application signs people in with an authorization code"

// beginThrough records which application a credential is posted through, and reports
// whether it may be. One that is not the platform's asks for an authorization code: a
// bare sign-in is one to IAM, and approving a device signs that device in as the person.
func beginThrough(c *zip.Ctx, db orm.DB, f loginForm) (*schema.Application, bool, error) {
	app, err := ResolveApp(c.Context(), db, f.ClientId, f.Application)
	if err = Unanswered("client", err); IsUnanswered(err) {
		return nil, false, err
	}
	if err != nil || !Foreign(app) {
		if err != nil {
			return nil, true, nil // what is wrong with a name that is no application's is said later
		}
		return app, true, nil
	}
	Through(c, app)
	return app, f.Type == "code", nil
}

// OwesSetup reports whether user has yet to enroll a factor their organization asks for,
// or to replace a password somebody else set. The step that does either is the account's:
// it is given to a holder of the password, who could take it anyway, and to IAM's own
// page and the platform's applications.
func OwesSetup(ctx context.Context, db orm.DB, user *schema.User, org *schema.Organization) (bool, error) {
	if user.NeedUpdatePassword {
		return true, nil
	}
	missing, err := factor.RequiredFactors(ctx, db, org, user)
	return len(missing) > 0, Unanswered("factors", err)
}

// ErrSetup refuses a sign-in through an application that is not the platform's to an
// account that owes its own setup (OwesSetup).
const ErrSetup = "finish setting up this account first: sign in to it on its own, then come back"

// finishesWhereItBegan reports whether f finishes the sign-in held as id through the
// application it began through, when that was not one of the platform's.
func finishesWhereItBegan(ctx context.Context, db orm.DB, id string, f loginForm) (bool, error) {
	ch, err := PeekChallenge(ctx, db, id, KindMfa, nowFunc())
	if IsUnanswered(err) {
		return false, err
	}
	if err != nil || ch.Purpose == "" {
		return true, nil // a challenge that is spent or gone is answered by the finish
	}
	app, err := ResolveApp(ctx, db, f.ClientId, f.Application)
	if err = Unanswered("client", err); IsUnanswered(err) {
		return false, err
	}
	return err == nil && CodePurpose(app) == ch.Purpose && f.Type == "code", nil
}
