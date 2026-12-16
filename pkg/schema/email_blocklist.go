// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"errors"
	"net"
	"net/mail"
	"os"
	"strings"
	"sync"
	"unicode"
)

const (
	// EnvBlockedEmailDomains is an optional comma-separated list of additional
	// email domains (exact and subdomains) to block at runtime without rebuilding.
	EnvBlockedEmailDomains = "IAM_BLOCKED_EMAIL_DOMAINS"

	// EnvAllowedEmailDomains is an optional comma-separated list of email domains
	// (exact and subdomains) explicitly exempted from the disposable/anonymous
	// blocklist for operational emergencies.
	EnvAllowedEmailDomains = "IAM_ALLOWED_EMAIL_DOMAINS"
)

var (
	// ErrInvalidEmail is returned when an email address is empty, malformed,
	// uses an IP literal, or lacks a valid FQDN with TLD.
	ErrInvalidEmail = errors.New("email is invalid")

	// ErrDisposableEmail is returned when an email address uses a blocked
	// disposable, temporary, or anonymous burner/relay domain.
	ErrDisposableEmail = errors.New("Disposable or anonymous email domains are not allowed")
)

// blockedEmailDomains is the built-in fail-closed set of disposable, temporary,
// burner, and anonymous email relay domains. Subdomains of any entry are
// matched automatically on dot boundaries.
//
// Sign in with Apple's privaterelay.appleid.com is deliberately NOT listed so
// legitimate Apple ID users can sign up and sign in normally.
var blockedEmailDomains = map[string]struct{}{
	// Confirmed abuse / attacker & Dec 2026 bulk-signup domains.
	"8m30mail.com":   {},
	"emailnox.live":  {},
	"euploading.com": {},
	"gacormail.me":   {},
	"opick.my.id":    {},
	"skidder.wtf":    {},
	"tempmail.ai":    {},

	// Major temporary / disposable mail providers.
	"10minemail.com":                {},
	"10minutemail.co.uk":            {},
	"10minutemail.com":              {},
	"10minutemail.de":               {},
	"10minutemail.net":              {},
	"10minutemail.org":              {},
	"420blaze.it":                   {},
	"airmail.cc":                    {},
	"binkmail.com":                  {},
	"byom.de":                       {},
	"cmail.club":                    {},
	"cmail.net":                     {},
	"cmail.org":                     {},
	"cock.li":                       {},
	"cock.lu":                       {},
	"cool.fr.nf":                    {},
	"courriel.fr.nf":                {},
	"crazymailing.com":              {},
	"cumallover.me":                 {},
	"dicksinhisan.us":               {},
	"dicksinmyan.us":                {},
	"discard.email":                 {},
	"discardmail.com":               {},
	"dispostable.com":               {},
	"dropmail.me":                   {},
	"emailfake.com":                 {},
	"emailnax.com":                  {},
	"emailondeck.com":               {},
	"eyepaste.com":                  {},
	"fakeinbox.com":                 {},
	"fakemail.net":                  {},
	"filzmail.com":                  {},
	"generator.email":               {},
	"getairmail.com":                {},
	"getbackinthe.kitchen":          {},
	"getnada.com":                   {},
	"getonemail.com":                {},
	"gishpuppy.com":                 {},
	"grr.la":                        {},
	"guerrillamail.biz":             {},
	"guerrillamail.com":             {},
	"guerrillamail.de":              {},
	"guerrillamail.info":            {},
	"guerrillamail.net":             {},
	"guerrillamail.org":             {},
	"guerrillamailblock.com":        {},
	"harakirimail.com":              {},
	"horsefucker.org":               {},
	"inboxbear.com":                 {},
	"inboxkitten.com":               {},
	"incognitomail.com":             {},
	"incognitomail.net":             {},
	"incognitomail.org":             {},
	"jetable.fr.nf":                 {},
	"jetable.org":                   {},
	"kasmail.com":                   {},
	"killmail.com":                  {},
	"killmail.net":                  {},
	"klzlk.com":                     {},
	"kurzepost.de":                  {},
	"litedrop.com":                  {},
	"loves.dicksinhisan.us":         {},
	"loves.dicksinmyan.us":          {},
	"mail-temporaire.fr":            {},
	"mail.gw":                       {},
	"mail.tm":                       {},
	"mailblocks.com":                {},
	"mailcatch.com":                 {},
	"maildrop.cc":                   {},
	"maildu.de":                     {},
	"mailexpire.com":                {},
	"mailforspam.com":               {},
	"mailin8r.com":                  {},
	"mailinator.com":                {},
	"mailinator.net":                {},
	"mailinator.org":                {},
	"mailinator.us":                 {},
	"mailinator2.com":               {},
	"mailmetrash.com":               {},
	"mailmoat.com":                  {},
	"mailnesia.com":                 {},
	"mailnull.com":                  {},
	"mailpoof.com":                  {},
	"mailsac.com":                   {},
	"mailscrap.com":                 {},
	"mailsiphon.com":                {},
	"mailtemp.info":                 {},
	"mailtothis.com":                {},
	"mailzilla.com":                 {},
	"mbx.cc":                        {},
	"meltmail.com":                  {},
	"memeware.net":                  {},
	"mintemail.com":                 {},
	"minuteinbox.com":               {},
	"mohmal.com":                    {},
	"moncourrier.fr.nf":             {},
	"monemail.fr.nf":                {},
	"monmail.fr.nf":                 {},
	"mt2014.com":                    {},
	"mvrht.net":                     {},
	"my10minutemail.com":            {},
	"mytemp.email":                  {},
	"mytrashmail.com":               {},
	"nada.email":                    {},
	"national.shitposting.agency":   {},
	"nervmich.net":                  {},
	"nervtmich.net":                 {},
	"netmails.com":                  {},
	"netmails.net":                  {},
	"no-spam.ws":                    {},
	"nomail.xl.cx":                  {},
	"nospam.ws":                     {},
	"nospam.ze.tc":                  {},
	"nospamfor.us":                  {},
	"nowhere.org":                   {},
	"nowmymail.com":                 {},
	"nurfuerspam.de":                {},
	"objectmail.com":                {},
	"obobbo.com":                    {},
	"oneoffemail.com":               {},
	"owlpic.com":                    {},
	"pokemail.net":                  {},
	"pookmail.com":                  {},
	"proxymail.eu":                  {},
	"putthisinyourspamdatabase.com": {},
	"quickinbox.com":                {},
	"rcpt.at":                       {},
	"recode.me":                     {},
	"rppkn.com":                     {},
	"rtrtr.com":                     {},
	"s0ny.net":                      {},
	"safe-mail.net":                 {},
	"saynotospams.com":              {},
	"selfdestructingmail.com":       {},
	"sendspamhere.com":              {},
	"sharklasers.com":               {},
	"shieldemail.com":               {},
	"shiftmail.com":                 {},
	"shitmail.me":                   {},
	"shortmail.net":                 {},
	"skeefmail.com":                 {},
	"slopsbox.com":                  {},
	"smellfear.com":                 {},
	"snakemail.com":                 {},
	"sneakemail.com":                {},
	"sofort-mail.de":                {},
	"sogetthis.com":                 {},
	"spam.la":                       {},
	"spam.su":                       {},
	"spam4.me":                      {},
	"spamavert.com":                 {},
	"spambog.com":                   {},
	"spambog.de":                    {},
	"spambog.ru":                    {},
	"spambowl.com":                  {},
	"spambox.us":                    {},
	"spamcannon.com":                {},
	"spamcannon.net":                {},
	"spamcero.com":                  {},
	"spamcon.org":                   {},
	"spamcorptastic.com":            {},
	"spamcowboy.com":                {},
	"spamday.com":                   {},
	"spamex.com":                    {},
	"spamfree.eu":                   {},
	"spamfree24.de":                 {},
	"spamfree24.eu":                 {},
	"spamfree24.info":               {},
	"spamfree24.net":                {},
	"spamfree24.org":                {},
	"spamgourmet.com":               {},
	"spamherelots.com":              {},
	"spamhereplease.com":            {},
	"spamhole.com":                  {},
	"spamify.com":                   {},
	"spaminator.de":                 {},
	"spamkill.info":                 {},
	"spaml.com":                     {},
	"spaml.de":                      {},
	"spammotel.com":                 {},
	"spamobox.com":                  {},
	"spamoff.de":                    {},
	"spamslicer.com":                {},
	"spamspot.com":                  {},
	"spamstack.net":                 {},
	"spamthis.co.uk":                {},
	"spamtrail.com":                 {},
	"speed.1s.fr":                   {},
	"supergreatmail.com":            {},
	"supermailer.jp":                {},
	"suremail.info":                 {},
	"teleworm.us":                   {},
	"temp-mail.com":                 {},
	"temp-mail.io":                  {},
	"temp-mail.org":                 {},
	"temp-mail.ru":                  {},
	"tempail.com":                   {},
	"tempalias.com":                 {},
	"tempe-mail.com":                {},
	"tempemail.biz":                 {},
	"tempemail.co.za":               {},
	"tempemail.com":                 {},
	"tempemail.net":                 {},
	"tempinbox.com":                 {},
	"tempmail.com":                  {},
	"tempmail.de":                   {},
	"tempmail.net":                  {},
	"tempmail.org":                  {},
	"tempmail.plus":                 {},
	"tempmailaddress.com":           {},
	"tempmailo.com":                 {},
	"tempomail.fr":                  {},
	"temporarily.de":                {},
	"temporarioemail.com.br":        {},
	"temporaryemail.net":            {},
	"temporaryemail.us":             {},
	"temporaryforwarding.com":       {},
	"temporaryinbox.com":            {},
	"tempr.email":                   {},
	"tfwno.gf":                      {},
	"thanksnospam.info":             {},
	"thankyou2010.com":              {},
	"thisisnotmyrealemail.com":      {},
	"throwawaymail.com":             {},
	"tmailor.com":                   {},
	"tmpmail.net":                   {},
	"tmpmail.org":                   {},
	"tradermail.info":               {},
	"trash-amil.com":                {},
	"trash-mail.at":                 {},
	"trash-mail.com":                {},
	"trash2009.com":                 {},
	"trashmail.at":                  {},
	"trashmail.com":                 {},
	"trashmail.de":                  {},
	"trashmail.me":                  {},
	"trashmail.net":                 {},
	"trashmail.org":                 {},
	"trashmail.ws":                  {},
	"trashymail.com":                {},
	"trbvm.com":                     {},
	"tyldd.com":                     {},
	"uggsrock.com":                  {},
	"upliftnow.com":                 {},
	"uplipht.com":                   {},
	"venompen.com":                  {},
	"veryrealemail.com":             {},
	"viditag.com":                   {},
	"viewcastmedia.com":             {},
	"waifu.club":                    {},
	"wants.dicksinhisan.us":         {},
	"wants.dicksinmyan.us":          {},
	"webm4il.info":                  {},
	"wegwerfadresse.de":             {},
	"wegwerfemail.com":              {},
	"wegwerfemail.de":               {},
	"wegwerfmail.de":                {},
	"wegwerfmail.info":              {},
	"wegwerfmail.net":               {},
	"wegwerfmail.org":               {},
	"wetrainbayarea.com":            {},
	"wetrainbayarea.org":            {},
	"wh4f.org":                      {},
	"wuzup.net":                     {},
	"wuzupmail.net":                 {},
	"xagloo.com":                    {},
	"xemaps.com":                    {},
	"xents.com":                     {},
	"xmaily.com":                    {},
	"xoxy.net":                      {},
	"yep.it":                        {},
	"yogamaven.com":                 {},
	"yopmail.com":                   {},
	"yopmail.fr":                    {},
	"yopmail.gq":                    {},
	"yopmail.net":                   {},
	"zehnminutenmail.de":            {},
	"zippymail.info":                {},
	"zoaxe.com":                     {},
	"zoemail.org":                   {},

	// Anonymous email forwarding / alias / burner relay domains.
	"33mail.com":        {},
	"8alias.com":        {},
	"8shield.net":       {},
	"abine.com":         {},
	"addy.io":           {},
	"aleeas.com":        {},
	"anonaddy.com":      {},
	"anonaddy.me":       {},
	"burner.kiwi":       {},
	"burnermail.io":     {},
	"cloaked.id":        {},
	"duck.com":          {},
	"e4ward.com":        {},
	"erine.email":       {},
	"hide.me":           {},
	"ironvest.com":      {},
	"mailshell.com":     {},
	"mozmail.com":       {},
	"passfwd.com":       {},
	"passinbox.com":     {},
	"passmail.com":      {},
	"passmail.net":      {},
	"relay.firefox.com": {},
	"simplelogin.co":    {},
	"simplelogin.com":   {},
	"simplelogin.fr":    {},
	"simplelogin.io":    {},
	"slmail.me":         {},
	"slmails.com":       {},
}

// envDomainCache caches parsed domain sets keyed on the raw env var value so
// runtime overrides are zero-allocation on the hot path and immediately observe
// env changes (including t.Setenv in tests) without manual resets.
type envDomainCache struct {
	mu  sync.RWMutex
	raw string
	set map[string]struct{}
}

func (c *envDomainCache) get(envName string) map[string]struct{} {
	raw := os.Getenv(envName)
	if raw == "" {
		return nil
	}
	c.mu.RLock()
	if c.raw == raw {
		set := c.set
		c.mu.RUnlock()
		return set
	}
	c.mu.RUnlock()

	parsed := parseDomainList(raw)
	c.mu.Lock()
	c.raw = raw
	c.set = parsed
	c.mu.Unlock()
	return parsed
}

var (
	extraBlockedDomains envDomainCache
	extraAllowedDomains envDomainCache
)

func parseDomainList(raw string) map[string]struct{} {
	var set map[string]struct{}
	for _, part := range strings.Split(raw, ",") {
		d := normalizeDomain(part)
		if d == "" {
			continue
		}
		if set == nil {
			set = make(map[string]struct{})
		}
		set[d] = struct{}{}
	}
	return set
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "@")
	d = strings.Trim(d, ".")
	return d
}

// domainInSet reports whether domain or any of its dot-bounded parent domains
// is present in set. It never matches partial label suffixes (e.g.
// "notskidder.wtf" does NOT match "skidder.wtf").
func domainInSet(domain string, set map[string]struct{}) bool {
	if len(set) == 0 || domain == "" {
		return false
	}
	for d := domain; d != ""; {
		if _, ok := set[d]; ok {
			return true
		}
		dot := strings.IndexByte(d, '.')
		if dot < 0 {
			break
		}
		d = d[dot+1:]
	}
	return false
}

// IsBlockedEmailDomain reports whether domain (exact or subdomain) is blocked
// by the built-in disposable/anonymous blocklist or IAM_BLOCKED_EMAIL_DOMAINS,
// unless explicitly exempted via IAM_ALLOWED_EMAIL_DOMAINS.
func IsBlockedEmailDomain(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	if domainInSet(d, extraAllowedDomains.get(EnvAllowedEmailDomains)) {
		return false
	}
	if domainInSet(d, blockedEmailDomains) {
		return true
	}
	return domainInSet(d, extraBlockedDomains.get(EnvBlockedEmailDomains))
}

// IsDisposableEmail reports whether email belongs to a blocked disposable or
// anonymous email domain. Malformed inputs without an '@' return false (use
// ValidateEmail for full syntax + blocklist enforcement).
func IsDisposableEmail(email string) bool {
	s := strings.ToLower(strings.TrimSpace(email))
	_, domain, ok := strings.Cut(s, "@")
	if !ok || strings.Contains(domain, "@") {
		return false
	}
	return IsBlockedEmailDomain(domain)
}

// ValidateEmail verifies that raw is a syntactically valid bare FQDN email
// address (rejecting empty, malformed, display-name, IP-literal, and
// single-label domains) and that its domain is not a blocked disposable or
// anonymous email service.
func ValidateEmail(raw string) error {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 254 {
		return ErrInvalidEmail
	}
	if strings.ContainsAny(s, " <>\",;:()\\") {
		return ErrInvalidEmail
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			return ErrInvalidEmail
		}
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return ErrInvalidEmail
	}
	if len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return ErrInvalidEmail
	}
	// Reject IP literals such as user@[1.2.3.4] or user@[IPv6:...].
	if strings.HasPrefix(domain, "[") || strings.HasSuffix(domain, "]") || net.ParseIP(strings.Trim(domain, "[]")) != nil {
		return ErrInvalidEmail
	}

	// Normalize a single trailing dot (DNS root form like USER@SKIDDER.WTF.) so
	// blocked domains are always rejected with ErrDisposableEmail even when
	// suffixed with a trailing dot, and reject trailing dots on non-blocked
	// addresses too so every stored mailbox has one canonical spelling.
	hasTrailingDot := strings.HasSuffix(domain, ".")
	cleanDomain := strings.TrimSuffix(domain, ".")
	if !isValidFQDN(cleanDomain) {
		return ErrInvalidEmail
	}
	if a, err := mail.ParseAddress(local + "@" + cleanDomain); err != nil || a.Name != "" || !strings.EqualFold(a.Address, local+"@"+cleanDomain) {
		return ErrInvalidEmail
	}
	if IsBlockedEmailDomain(cleanDomain) {
		return ErrDisposableEmail
	}
	if hasTrailingDot {
		return ErrInvalidEmail
	}
	return nil
}

// isValidFQDN reports whether domain is a multi-label DNS hostname with valid
// LDH labels and a valid TLD (at least 2 ASCII letters or a punycode xn--
// label), rejecting single-label hostnames (e.g. localhost) and bare IPs.
func isValidFQDN(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	if strings.HasPrefix(tld, "xn--") {
		return len(tld) > 4
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}
