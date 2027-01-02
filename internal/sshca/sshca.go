// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package sshca serves the Hanzo IAM SSH Certificate Authority surface:
//
//   - GET  /v1/iam/ssh/ca           (public, cacheable) returns the authority's
//     OpenSSH public keys as authorized_keys lines for offline verification by
//     Hanzo Factory (services/auth/sshcert.go) and TrustedUserCAKeys.
//   - POST /v1/iam/ssh/certificate  (authenticated human bearer) signs a
//     short-lived OpenSSH user certificate bound strictly to the authenticated
//     IAM subject and org memberships.
//   - POST /v1/iam/ssh/ca           (authenticated human bearer) alias to the
//     same certificate-signing handler.
//
// The authority fails closed (503) whenever no CA key is configured, rejects
// application/program/impersonated/delegated tokens (403), clamps validity to
// both MaxTTL and the presenting bearer token's exp, and strips interactive
// forwarding extensions (git-only least privilege).
package sshca

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
	policy "hanzo.ai/authz"
	"hanzo.ai/orm"
	"zap-proto.io/zip"

	"hanzo.ai/iam/internal/httpx"
	"hanzo.ai/iam/internal/oidc"
	"hanzo.ai/iam/internal/principal"
	"hanzo.ai/iam/pkg/schema"
	"hanzo.ai/iam/pkg/store"
)

const (
	// PathCA is the canonical SSH CA endpoint: GET publishes CA public keys,
	// POST signs a user certificate.
	PathCA = "/v1/iam/ssh/ca"
	// PathCertificate is the canonical certificate-issuance endpoint consumed
	// by `hanzo auth ssh-cert` (hanzoai/git docs/iam-cutover.md).
	PathCertificate = "/v1/iam/ssh/certificate"

	// DefaultTTL is used when the caller omits ttl.
	DefaultTTL = 4 * time.Hour
	// MinTTL is the shortest accepted certificate lifetime.
	MinTTL = 1 * time.Minute
	// MaxTTL is the longest accepted certificate lifetime (strictly <= 24h sshMaxLife).
	MaxTTL = 8 * time.Hour

	clockSkewLeeway = 30 * time.Second
	defaultAudience = "hanzo-git"
	auditAction     = "ssh.cert.issue"
)

var (
	defaultTokenAudiences   = []string{"hanzo-git", "hanzo-cli", "https://git.zt", "https://factory.hanzo.ai"}
	defaultAllowedAudiences = []string{"hanzo-git", "https://git.zt", "https://factory.hanzo.ai"}
)

// IssueRequest is the JSON request body accepted by POST /v1/iam/ssh/certificate
// and POST /v1/iam/ssh/ca.
type IssueRequest struct {
	PublicKey     string `json:"public_key" url:"-"`
	TTL           string `json:"ttl,omitempty" url:"-"`
	Audience      string `json:"audience,omitempty" url:"-"`
	SourceAddress string `json:"source_address,omitempty" url:"-"`
}

// IssueResponse is returned on successful user certificate issuance.
type IssueResponse struct {
	Certificate    string `json:"certificate"`
	Expires        string `json:"expires"`
	ValidAfter     string `json:"valid_after"`
	Serial         uint64 `json:"serial"`
	Principal      string `json:"principal"`
	KeyFingerprint string `json:"key_fingerprint"`
	CAFingerprint  string `json:"ca_fingerprint"`
	Audience       string `json:"audience"`
}

// Handler binds the SSH CA operations to an orm store and CA key Provider.
type Handler struct {
	db       orm.DB
	provider Provider
	now      func() time.Time
}

// NewHandler creates a Handler backed by db and provider (defaulting to DefaultProvider).
func NewHandler(db orm.DB, provider Provider) *Handler {
	if provider == nil {
		provider = DefaultProvider
	}
	return &Handler{
		db:       db,
		provider: provider,
		now:      time.Now,
	}
}

// RoutePublic registers the public GET /v1/iam/ssh/ca key-discovery endpoint.
func RoutePublic(app *zip.Group) {
	RoutePublicWith(app, DefaultProvider)
}

// RoutePublicWith registers GET /v1/iam/ssh/ca using an explicit Provider.
func RoutePublicWith(app *zip.Group, provider Provider) {
	h := NewHandler(nil, provider)
	bind, keys := httpx.REST[string](func(c *zip.Ctx, _ *struct{}) error {
		return h.ServePublicKeys(c)
	})
	public := app.Group("", bind)
	public.Get(PathCA, keys, zip.Produces("text/plain"), zip.WithStatus(http.StatusOK), zip.WithSummary("Get the SSH certificate authority public keys"))
}

// Route registers the authenticated certificate-issuance endpoints on the guarded
// IAM group, where authz.Guard has already verified the bearer token.
func Route(app *zip.Group, db orm.DB) {
	RouteWith(app, db, DefaultProvider)
}

// RouteWith registers the authenticated certificate-issuance endpoints with an
// explicit Provider.
func RouteWith(app *zip.Group, db orm.DB, provider Provider) {
	h := NewHandler(db, provider)
	bind, issue := httpx.REST[IssueResponse](h.issue)
	g := app.Group("", bind)
	g.Post(PathCertificate, issue, zip.WithStatus(http.StatusOK), zip.WithSummary("Issue a short-lived SSH user certificate"))
	g.Post(PathCA, issue, zip.WithStatus(http.StatusOK), zip.WithSummary("Issue a short-lived SSH user certificate (CA alias)"))
}

// ServePublicKeys handles GET /v1/iam/ssh/ca, returning one OpenSSH
// authorized_keys line per configured CA public key. Fails closed (503) when
// unconfigured.
func (h *Handler) ServePublicKeys(c *zip.Ctx) error {
	auth, err := h.provider.Authority()
	if err != nil {
		if errors.Is(err, ErrNotConfigured) {
			return writeJSONError(c, http.StatusServiceUnavailable, "ssh ca is not configured")
		}
		return writeJSONError(c, http.StatusServiceUnavailable, "ssh ca unavailable")
	}
	c.SetHeader("Content-Type", "text/plain; charset=utf-8")
	c.SetHeader("Cache-Control", "public, max-age=900")
	return c.String(http.StatusOK, auth.AuthorizedKeys())
}

// Delay decoding until the bearer has been checked. Only the original JSON
// body may supply certificate fields, regardless of query parameters.
type issueInput struct {
	IssueRequest
	body []byte
}

func (in *issueInput) Parse(_ string, body []byte) error {
	in.body = body
	return nil
}

// IssueCertificate handles POST /v1/iam/ssh/certificate and POST /v1/iam/ssh/ca.
func (h *Handler) IssueCertificate(c *zip.Ctx) error {
	return h.issue(c, &issueInput{body: c.Body()})
}

func (h *Handler) issue(c *zip.Ctx, in *issueInput) error {
	p, ok := principal.From(c.Context())
	if !ok {
		return writeJSONError(c, http.StatusUnauthorized, "authentication required")
	}
	if p.App != nil || p.User == "" {
		return writeJSONError(c, http.StatusForbidden, "ssh certificates are issued to human identities only")
	}

	bearer := httpx.Bearer(c)
	if bearer == "" {
		return writeJSONError(c, http.StatusUnauthorized, "bearer token required")
	}

	ctx := c.Context()
	claims, err := oidc.VerifyToken(ctx, h.db, bearer)
	if oidc.IsUnanswered(err) {
		const msg = "the token could not be checked; try again"
		c.SetHeader("Retry-After", oidc.RetryAfter)
		return c.JSON(http.StatusServiceUnavailable, map[string]any{
			"status": "error", "code": "temporarily_unavailable", "error": msg, "msg": msg,
		})
	}
	if err != nil {
		return writeJSONError(c, http.StatusUnauthorized, "invalid bearer token")
	}
	if claims.Type == schema.Program {
		return writeJSONError(c, http.StatusForbidden, "application tokens cannot request ssh certificates")
	}
	if claims.Act != nil || claims.Imp {
		return writeJSONError(c, http.StatusForbidden, "delegated or impersonated tokens cannot request ssh certificates")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return writeJSONError(c, http.StatusUnauthorized, "token missing subject")
	}

	if !tokenAudienceAllowed(claims.Audience) {
		return writeJSONError(c, http.StatusForbidden, "token audience is not authorized for ssh certificate issuance")
	}

	auth, err := h.provider.Authority()
	if err != nil {
		if errors.Is(err, ErrNotConfigured) {
			return writeJSONError(c, http.StatusServiceUnavailable, "ssh ca is not configured")
		}
		return writeJSONError(c, http.StatusServiceUnavailable, "ssh ca unavailable")
	}

	var req IssueRequest
	if err := json.Unmarshal(in.body, &req); err != nil {
		return writeJSONError(c, http.StatusBadRequest, "invalid json request body")
	}

	normalizedPub, err := schema.ValidateSshPublicKey(req.PublicKey)
	if err != nil {
		return writeJSONError(c, http.StatusBadRequest, err.Error())
	}
	pubKey, _, _, _, err := gossh.ParseAuthorizedKey([]byte(normalizedPub))
	if err != nil {
		return writeJSONError(c, http.StatusBadRequest, "invalid ssh public key")
	}
	if err := validateApprovedKey(pubKey); err != nil {
		return writeJSONError(c, http.StatusBadRequest, err.Error())
	}

	ttl, err := parseTTL(req.TTL)
	if err != nil {
		return writeJSONError(c, http.StatusBadRequest, err.Error())
	}

	targetAud, err := resolveTargetAudience(req.Audience)
	if err != nil {
		return writeJSONError(c, http.StatusBadRequest, err.Error())
	}

	sourceAddr, err := validateSourceAddress(req.SourceAddress)
	if err != nil {
		return writeJSONError(c, http.StatusBadRequest, err.Error())
	}

	user, err := store.GetUserBySubject(ctx, h.db, claims.Subject)
	if err != nil {
		return writeJSONError(c, http.StatusInternalServerError, "failed to load user")
	}
	if user == nil || user.IsForbidden || user.IsDeleted {
		return writeJSONError(c, http.StatusForbidden, "account is not active")
	}
	if user.Owner == "" || policy.HasUnsafeRune(user.Owner) {
		return writeJSONError(c, http.StatusForbidden, "account has no valid home organization")
	}

	now := h.now().UTC()
	validAfter := now.Add(-clockSkewLeeway)
	validBefore := now.Add(ttl)

	// A certificate must never outlive the presenting IAM token.
	if claims.ExpiresAt != nil {
		tokenExp := claims.ExpiresAt.Time.UTC()
		if !tokenExp.After(now) {
			return writeJSONError(c, http.StatusUnauthorized, "bearer token expired")
		}
		if validBefore.After(tokenExp) {
			validBefore = tokenExp
		}
	}
	if !validBefore.After(validAfter) {
		return writeJSONError(c, http.StatusUnauthorized, "bearer token lifetime too short for certificate")
	}

	serial, err := randomSerial()
	if err != nil {
		return writeJSONError(c, http.StatusInternalServerError, "failed to generate certificate serial")
	}

	clientID := strings.TrimSpace(claims.Azp)
	if clientID == "" && len(claims.Audience) > 0 {
		clientID = strings.TrimSpace(claims.Audience[0])
	}
	clientOrg := strings.TrimSpace(claims.Owner)
	if clientOrg == "" {
		clientOrg = user.Owner
	}

	emailVerified := "false"
	if user.EmailVerified {
		emailVerified = "true"
	}

	// Extensions match hanzoai/git services/auth/sshcert.go verbatim.
	// Forwarding and shell extensions (permit-port-forwarding, permit-pty, etc.)
	// are intentionally omitted for least-privilege git transport.
	exts := map[string]string{
		"name@hanzo.ai":           user.Name,
		"email-verified@hanzo.ai": emailVerified,
		"home@hanzo.ai":           user.Owner,
		"aud@hanzo.ai":            targetAud,
		"client@hanzo.ai":         clientID,
		"owner@hanzo.ai":          clientOrg,
	}
	if user.Email != "" {
		exts["email@hanzo.ai"] = user.Email
	}
	if orgs := formatOrgs(user.Owner, p.Orgs, claims.Orgs); orgs != "" {
		exts["orgs@hanzo.ai"] = orgs
	}
	if scope := strings.TrimSpace(claims.Scope); scope != "" {
		exts["scope@hanzo.ai"] = scope
	}

	critOpts := map[string]string{}
	if sourceAddr != "" {
		critOpts["source-address"] = sourceAddr
	}

	cert := &gossh.Certificate{
		Key:             pubKey,
		Serial:          serial,
		CertType:        gossh.UserCert,
		KeyId:           fmt.Sprintf("hanzo:%s/%s:%s", user.Owner, user.Name, claims.Subject),
		ValidPrincipals: []string{claims.Subject},
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions: gossh.Permissions{
			CriticalOptions: critOpts,
			Extensions:      exts,
		},
	}

	if err := cert.SignCert(rand.Reader, auth.Signer); err != nil {
		return writeJSONError(c, http.StatusInternalServerError, "failed to sign ssh certificate")
	}

	certLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(cert)))
	keyFP := gossh.FingerprintSHA256(pubKey)

	h.recordAudit(ctx, c, user, claims.Subject, clientID, targetAud, keyFP, auth.Fingerprint, serial, validAfter, validBefore, sourceAddr)

	return c.JSON(http.StatusOK, IssueResponse{
		Certificate:    certLine,
		Expires:        validBefore.Format(time.RFC3339),
		ValidAfter:     validAfter.Format(time.RFC3339),
		Serial:         serial,
		Principal:      claims.Subject,
		KeyFingerprint: keyFP,
		CAFingerprint:  auth.Fingerprint,
		Audience:       targetAud,
	})
}

func (h *Handler) recordAudit(
	ctx context.Context,
	c *zip.Ctx,
	user *schema.User,
	subject, clientID, audience, keyFP, caFP string,
	serial uint64,
	validAfter, validBefore time.Time,
	sourceAddr string,
) {
	if h.db == nil {
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"serial":          serial,
		"principal":       subject,
		"key_fingerprint": keyFP,
		"ca_fingerprint":  caFP,
		"audience":        audience,
		"client":          clientID,
		"valid_after":     validAfter.Format(time.RFC3339),
		"valid_before":    validBefore.Format(time.RFC3339),
		"source_address":  sourceAddr,
	})
	now := h.now().UTC()
	entry := orm.New[schema.AuditLog](h.db)
	entry.Owner = user.Owner
	entry.Name = fmt.Sprintf("ssh-cert-%d-%x", now.UnixNano(), serial)
	entry.CreatedTime = now.Format(time.RFC3339)
	entry.Organization = user.Owner
	entry.ClientIp = httpx.ClientIP(c)
	entry.User = user.Owner + "/" + user.Name
	entry.Method = http.MethodPost
	entry.RequestUri = c.Path()
	entry.Action = auditAction
	entry.Object = string(meta)
	entry.StatusCode = http.StatusOK
	entry.SetId(user.Owner + "/" + entry.Name)
	_ = entry.CreateCtx(ctx)
}

func parseTTL(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultTTL, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid ttl %q", raw)
	}
	if d < MinTTL {
		return 0, fmt.Errorf("ttl must be at least %s", MinTTL)
	}
	if d > MaxTTL {
		return 0, fmt.Errorf("ttl must not exceed %s", MaxTTL)
	}
	return d, nil
}

func tokenAudienceAllowed(auds []string) bool {
	allowed := csvEnvOrDefault(EnvTokenAudiences, defaultTokenAudiences)
	for _, a := range auds {
		if slices.Contains(allowed, strings.TrimSpace(a)) {
			return true
		}
	}
	return false
}

func resolveTargetAudience(requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		requested = defaultAudience
	}
	if strings.ContainsAny(requested, ", \t\r\n") || policy.HasUnsafeRune(requested) {
		return "", errors.New("invalid audience")
	}
	allowed := csvEnvOrDefault(EnvAllowedAudiences, defaultAllowedAudiences)
	if !slices.Contains(allowed, requested) {
		return "", fmt.Errorf("audience %q is not allowed", requested)
	}
	return requested, nil
}

func validateSourceAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return "", errors.New("source_address contains empty entry")
		}
		if _, cidr, err := net.ParseCIDR(entry); err == nil {
			cleaned = append(cleaned, cidr.String())
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			cleaned = append(cleaned, ip.String())
			continue
		}
		return "", fmt.Errorf("invalid source_address entry %q", entry)
	}
	return strings.Join(cleaned, ","), nil
}

func formatOrgs(home string, principalOrgs map[string]policy.Role, claimOrgs []schema.OrgRef) string {
	merged := map[string]string{}
	for _, o := range claimOrgs {
		if o.Org == "" || policy.HasUnsafeRune(o.Org) {
			continue
		}
		role := o.Role
		if role == "" {
			role = string(policy.Member)
		}
		merged[o.Org] = role
	}
	for org, role := range principalOrgs {
		if org == "" || policy.HasUnsafeRune(org) {
			continue
		}
		r := string(role)
		if r == "" {
			r = string(policy.Member)
		}
		merged[org] = r
	}
	if _, ok := merged[home]; !ok && home != "" {
		merged[home] = string(policy.Member)
	}
	names := make([]string, 0, len(merged))
	for org := range merged {
		if org != home {
			names = append(names, org)
		}
	}
	sort.Strings(names)
	ordered := make([]string, 0, len(merged))
	if role, ok := merged[home]; ok {
		ordered = append(ordered, home+":"+role)
	}
	for _, org := range names {
		ordered = append(ordered, org+":"+merged[org])
	}
	return strings.Join(ordered, ",")
}

func csvEnvOrDefault(envKey string, fallback []string) []string {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

func randomSerial() (uint64, error) {
	var buf [8]byte
	for range 4 {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		if s := binary.BigEndian.Uint64(buf[:]); s != 0 {
			return s, nil
		}
	}
	return 1, nil
}

func writeJSONError(c *zip.Ctx, status int, msg string) error {
	return c.JSON(status, map[string]any{
		"status": "error",
		"error":  msg,
		"msg":    msg,
	})
}
