// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package otp

import (
	_ "embed"
	"fmt"
	"html/template"
	"net/url"
	"strings"

	"hanzo.ai/iam/pkg/schema"
)

// The sign-in mail: one code and the link that spends it, designed for an email
// client and worded again as plain text beside it.
//
// It is WHITE-LABEL BY THE ORG ROW. The name a reader sees is the org's
// DisplayName and the site is its WebsiteUrl, so hanzo's mail says Hanzo and
// hanzo.ai and a Lux org's says its own; nothing here names a brand. The mark is
// the site's own image at [MarkPath], a raster an email client can show (an SVG
// is not one: Gmail drops it). A site that serves none shows the name as the
// image's alt text.

// MarkPath is where a brand's site serves the square mark its sign-in mail shows:
// a PNG, opaque, at three times its 44px display size.
const MarkPath = "/email/mark.png"

//go:embed signin.html
var signinHTML string

// signinPage is parsed once at init: a template that does not parse is a build
// defect, and html/template's contextual escaping is what keeps an address or a
// link from writing markup into the mail.
var signinPage = template.Must(template.New("signin").Parse(signinHTML))

// mail is what the sign-in page is drawn from.
type mail struct {
	Brand     string // the org's display name, or ""
	Site      string // https://<host> of the org's site, or ""
	Host      string // that host, for the footer
	Mark      string // the site's mark, or "" with no site
	Headline  string
	Preheader string // the line an inbox shows beside the subject
	Link      string // the link with its fragment, or "" for the code alone
	Code      string
	Minutes   int
}

// brand fills d's name, site and mark from org's row.
func (d *mail) brand(org *schema.Organization) {
	d.Brand = strings.TrimSpace(org.DisplayName)
	if u := site(org.WebsiteUrl); u != nil {
		d.Site = u.String()
		d.Host = u.Host
		d.Mark = d.Site + MarkPath
	}
}

// draw renders d as the sign-in page.
func (d mail) draw() (string, error) {
	var page strings.Builder
	if err := signinPage.Execute(&page, d); err != nil {
		return "", fmt.Errorf("otp: draw the sign-in mail: %w", err)
	}
	return page.String(), nil
}

// signin words one sign-in code for one email, from org, with link beside it. The
// link is link plus a fragment carrying the address and the code, which the page it
// opens reads to finish the sign-in; a fragment never reaches a server, so neither
// lands in a request log. The code is printed as well, for a person who reads the
// mail on another device. The expiry is rendered from [TTL].
func signin(org *schema.Organization, to, code, link string) (Message, error) {
	fragment := url.Values{"email": {to}, "code": {code}}.Encode()
	d := mail{
		Link:      link + "#" + fragment,
		Code:      code,
		Minutes:   int(TTL.Minutes()),
		Preheader: "Your sign-in code is " + code + ".",
	}
	d.brand(org)
	subject := "Your sign-in link"
	d.Headline = "Sign in"
	if d.Brand != "" {
		subject = "Your " + d.Brand + " sign-in link"
		d.Headline = "Sign in to " + d.Brand
	}

	html, err := d.draw()
	if err != nil {
		return Message{}, err
	}
	return Message{
		Org:     org.Name,
		Channel: Email,
		To:      to,
		Subject: subject,
		Body: fmt.Sprintf("%s\n\nOpen this link to sign in:\n%s\n\nOr enter this code: %s\n\n"+
			"This link and code expire in %d minutes. Don't share them with anyone.\n"+
			"If you didn't request this, you can ignore this email.",
			d.Headline, d.Link, code, d.Minutes),
		HTML: html,
	}, nil
}

// verification words one code for one email where no link can go — a second
// factor, or a sign-in asked for from a page that is none of the application's —
// as the sign-in mail without its link, from org. The plain wording beside it is
// [message]'s, word for word, so the text part, an SMS and this mail say one thing.
func verification(org *schema.Organization, to, code string) (Message, error) {
	m := message(org.Name, Email, to, code)
	d := mail{Code: code, Minutes: int(TTL.Minutes()), Preheader: "Your verification code is " + code + "."}
	d.brand(org)
	d.Headline = "Your verification code"
	if d.Brand != "" {
		d.Headline = "Your " + d.Brand + " verification code"
	}
	html, err := d.draw()
	if err != nil {
		return Message{}, err
	}
	m.Subject = d.Headline
	m.HTML = html
	return m, nil
}

// reset draws m, the code that sets a new password, as the same page.
func reset(org *schema.Organization, m Message, code string) (Message, error) {
	d := mail{Code: code, Minutes: int(TTL.Minutes()), Preheader: "Your code to set a new password is " + code + "."}
	d.brand(org)
	d.Headline = "Set a new password"
	if d.Brand != "" {
		d.Headline = "Set a new " + d.Brand + " password"
	}
	html, err := d.draw()
	if err != nil {
		return Message{}, err
	}
	m.Subject, m.HTML = d.Headline, html
	return m, nil
}

// site is the org's WebsiteUrl as an origin the mail may link to and load its mark
// from: https, a host, no credentials; its path is dropped. Anything else is nil,
// and the mail then carries no mark and no footer link.
func site(raw string) *url.URL {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil
	}
	return &url.URL{Scheme: "https", Host: u.Host}
}
