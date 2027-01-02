// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kv "hanzo.ai/kv"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

// KV is an optional distributed key-value cache (e.g. Hanzo KV / Valkey) shared
// across IAM replicas. Implementations must be safe for concurrent use and
// fail-open (return ok=false on transient errors) so a cache outage never blocks
// authentication.
type KV interface {
	Get(ctx context.Context, key string) ([]byte, bool)
	Set(ctx context.Context, key string, val []byte, ttl time.Duration)
	Del(ctx context.Context, keys ...string)
}

// HanzoKV adapts either a native Pure-PQ mTLS 1.3 Hanzo KV ZAP client
// (zap://<host>.zt, zap+pq://, zap+purepq://, default port 9999; or local UDS
// zap:///path/to.sock) or a hanzo.ai/kv RESP client to the store.KV interface.
// Every operation uses a tight timeout so a degraded KV pod never stalls login.
type HanzoKV struct {
	zap     *zapKVClient
	client  kv.UniversalClient
	prefix  string
	timeout time.Duration
}

// NewHanzoKV wraps an existing Hanzo KV client with a namespace prefix
// (defaulting to "iam:v1:").
func NewHanzoKV(client kv.UniversalClient, prefix string) *HanzoKV {
	if client == nil {
		return nil
	}
	if prefix == "" {
		prefix = "iam:v1:"
	}
	return &HanzoKV{
		client:  client,
		prefix:  prefix,
		timeout: 50 * time.Millisecond,
	}
}

// normalizeKVURL validates rawURL and maps legacy valkey:// / valkeys://
// schemes to kv:// / kvs:// while passing Pure-PQ binary ZAP schemes
// (zap+pq://, zap+purepq://, zap://) and native kv://, kvs://, unix:// URLs
// untouched.
func normalizeKVURL(rawURL string) (string, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return "", fmt.Errorf("store: empty KV URL")
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return "", fmt.Errorf("store: invalid KV URL: %w", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "zap+pq", "zap+purepq", "zap", "zap+unix", "zap+tls", "kv", "kvs", "unix":
		return u, nil
	case "valkey":
		parsed.Scheme = "kv"
		return parsed.String(), nil
	case "valkeys":
		parsed.Scheme = "kvs"
		return parsed.String(), nil
	default:
		return u, nil
	}
}

// OpenKV connects to a Hanzo KV endpoint.
//
// Canonical Pure-PQ mTLS 1.3 binary ZAP endpoints (zap://<host>.zt, zap+pq://,
// zap+purepq://, default port 9999) and local UDS (zap:///path/to.sock) are
// preferred. Non-Pure-PQ zap+tls:// and cluster-local *.svc.cluster.local hosts
// are refused fail-closed. RESP endpoints (kv://, kvs://, unix://, and legacy
// valkey:// / valkeys://) remain supported for fallback.
func OpenKV(ctx context.Context, rawURL string) (*HanzoKV, error) {
	normalized, err := normalizeKVURL(rawURL)
	if err != nil {
		return nil, err
	}
	if isZAPKVScheme(normalized) {
		zc, err := openZAPKV(ctx, normalized, nil)
		if err != nil {
			return nil, err
		}
		return &HanzoKV{
			zap:     zc,
			prefix:  "iam:v1:",
			timeout: 50 * time.Millisecond,
		}, nil
	}
	opts, err := kv.ParseURL(normalized)
	if err != nil {
		return nil, fmt.Errorf("store: parse KV URL: %w", err)
	}
	opts.DialTimeout = 2 * time.Second
	opts.ReadTimeout = 200 * time.Millisecond
	opts.WriteTimeout = 200 * time.Millisecond
	client := kv.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("store: ping KV: %w", err)
	}
	return NewHanzoKV(client, "iam:v1:"), nil
}

// Close closes the underlying Hanzo KV connection pool.
func (h *HanzoKV) Close() error {
	if h == nil {
		return nil
	}
	if h.zap != nil {
		return h.zap.Close()
	}
	if h.client == nil {
		return nil
	}
	return h.client.Close()
}

func (h *HanzoKV) Get(ctx context.Context, key string) ([]byte, bool) {
	if h == nil {
		return nil, false
	}
	c, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	if h.zap != nil {
		b, err := h.zap.Get(c, h.prefix+key)
		if err != nil || len(b) == 0 {
			return nil, false
		}
		return b, true
	}
	if h.client == nil {
		return nil, false
	}
	b, err := h.client.Get(c, h.prefix+key).Bytes()
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

func (h *HanzoKV) Set(ctx context.Context, key string, val []byte, ttl time.Duration) {
	if h == nil || len(val) == 0 || ttl <= 0 {
		return
	}
	c, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	if h.zap != nil {
		_ = h.zap.Set(c, h.prefix+key, val, ttl)
		return
	}
	if h.client == nil {
		return
	}
	_ = h.client.Set(c, h.prefix+key, val, ttl).Err()
}

func (h *HanzoKV) Del(ctx context.Context, keys ...string) {
	if h == nil || len(keys) == 0 {
		return
	}
	prefixed := make([]string, len(keys))
	for i, k := range keys {
		prefixed[i] = h.prefix + k
	}
	c, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	if h.zap != nil {
		_ = h.zap.Del(c, prefixed...)
		return
	}
	if h.client == nil {
		return
	}
	_ = h.client.Del(c, prefixed...).Err()
}

// --- L1 + L2 Hot-Read Cache for Applications, Providers & Organizations ---

type cacheEntry struct {
	data      []byte
	app       *schema.Application
	prov      *schema.Provider
	org       *schema.Organization
	expiresAt time.Time
}

type hotCache struct {
	ttl time.Duration
	l2  KV
	mu  sync.RWMutex
	l1  map[string]cacheEntry
}

var (
	activeCache atomic.Pointer[hotCache]
	sharedKV    atomic.Pointer[kvBox]
	dbPrefixMap sync.Map // comparable orm.DB -> string
)

type kvBox struct {
	kv KV
}

// DefaultCacheTTL is the default L1/L2 TTL for hot Application and Provider
// lookups on the OAuth authorize / auth-methods path. Writes through IAM's
// CRUD handlers invalidate immediately; the TTL bounds staleness across
// out-of-band DB edits or multi-replica writes.
const DefaultCacheTTL = 60 * time.Second

// UseKV installs a shared L2 KV store for both store hot-reads (applications,
// providers) and OIDC federation caches (IdP discovery, JWKS). Calling UseKV(nil)
// clears the L2 backend while preserving any L1 cache configuration.
func UseKV(l2 KV) {
	if l2 == nil {
		sharedKV.Store(nil)
	} else {
		sharedKV.Store(&kvBox{kv: l2})
	}
	if cur := activeCache.Load(); cur != nil {
		EnableCache(cur.ttl, l2)
	}
}

// SharedKV returns the currently installed distributed KV backend, or nil.
func SharedKV() KV {
	if b := sharedKV.Load(); b != nil {
		return b.kv
	}
	return nil
}

// EnableCache activates the L1 in-memory + optional L2 KV cache for hot store
// reads (GetApplicationByClientId, GetProvider). A zero or negative ttl
// disables the cache.
func EnableCache(ttl time.Duration, l2 KV) {
	if ttl <= 0 {
		activeCache.Store(nil)
		return
	}
	if l2 != nil {
		sharedKV.Store(&kvBox{kv: l2})
	} else if b := sharedKV.Load(); b != nil {
		l2 = b.kv
	}
	activeCache.Store(&hotCache{
		ttl: ttl,
		l2:  l2,
		l1:  make(map[string]cacheEntry),
	})
}

// DisableCache turns off the store hot-read cache (used by tests or explicit
// IAM_CACHE_TTL=0 opt-outs).
func DisableCache() {
	activeCache.Store(nil)
}

func (c *hotCache) getEntry(ctx context.Context, l1Key, l2Key string) (cacheEntry, bool) {
	now := time.Now()
	c.mu.RLock()
	e, ok := c.l1[l1Key]
	c.mu.RUnlock()
	if ok && now.Before(e.expiresAt) {
		return e, true
	}
	if c.l2 != nil {
		if b, hit := c.l2.Get(ctx, l2Key); hit {
			entry := cacheEntry{data: b, expiresAt: now.Add(c.ttl)}
			c.setL1Entry(l1Key, entry)
			return entry, true
		}
	}
	return cacheEntry{}, false
}

func (c *hotCache) setL1Entry(l1Key string, entry cacheEntry) {
	c.mu.Lock()
	if len(c.l1) > 4096 {
		now := time.Now()
		for k, v := range c.l1 {
			if now.After(v.expiresAt) {
				delete(c.l1, k)
			}
		}
	}
	c.l1[l1Key] = entry
	c.mu.Unlock()
}

func (c *hotCache) del(ctx context.Context, l1Key, l2Key string) {
	c.mu.Lock()
	delete(c.l1, l1Key)
	c.mu.Unlock()
	if c.l2 != nil {
		c.l2.Del(ctx, l2Key)
	}
}

func dbKeyPrefix(db orm.DB) string {
	if db == nil {
		return "nil:"
	}
	if t := reflect.TypeOf(db); t != nil && t.Comparable() {
		if v, ok := dbPrefixMap.Load(db); ok {
			return v.(string)
		}
		p := fmt.Sprintf("%p:", db)
		dbPrefixMap.Store(db, p)
		return p
	}
	return fmt.Sprintf("%p:", db)
}

func appCacheKeys(db orm.DB, clientId string) (l1Key, l2Key string) {
	l2Key = "app:cid:" + clientId
	return dbKeyPrefix(db) + l2Key, l2Key
}

func providerCacheKeys(db orm.DB, owner, name string) (l1Key, l2Key string) {
	l2Key = "prov:" + owner + "/" + name
	return dbKeyPrefix(db) + l2Key, l2Key
}

func orgCacheKeys(db orm.DB, name string) (l1Key, l2Key string) {
	l2Key = "org:" + name
	return dbKeyPrefix(db) + l2Key, l2Key
}

// InvalidateOrganization evicts cached organization lookups for each given
// name from both L1 memory and L2 KV. Safe to call when caching is disabled.
func InvalidateOrganization(ctx context.Context, db orm.DB, names ...string) {
	c := activeCache.Load()
	if c == nil {
		return
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		l1Key, l2Key := orgCacheKeys(db, name)
		c.del(ctx, l1Key, l2Key)
	}
}

// InvalidateApplication evicts cached application lookups for each given
// clientId from both L1 memory and L2 KV. Safe to call when caching is disabled.
func InvalidateApplication(ctx context.Context, db orm.DB, clientIds ...string) {
	c := activeCache.Load()
	if c == nil {
		return
	}
	for _, cid := range clientIds {
		if cid == "" {
			continue
		}
		l1Key, l2Key := appCacheKeys(db, cid)
		c.del(ctx, l1Key, l2Key)
	}
}

// InvalidateProvider evicts a cached provider lookup from both L1 memory and L2
// KV. Safe to call when caching is disabled.
func InvalidateProvider(ctx context.Context, db orm.DB, owner, name string) {
	c := activeCache.Load()
	if c == nil || name == "" {
		return
	}
	if owner == "" {
		owner = "admin"
	}
	l1Key, l2Key := providerCacheKeys(db, owner, name)
	c.del(ctx, l1Key, l2Key)
}

func cloneApplication(src *schema.Application, db orm.DB) *schema.Application {
	cp := *src
	cp.OrganizationObj = nil
	cp.CertObj = nil
	if len(src.Providers) > 0 {
		cp.Providers = make([]*schema.ProviderItem, len(src.Providers))
		for i, item := range src.Providers {
			if item == nil {
				continue
			}
			it := *item
			it.Provider = nil
			if item.BindingRule != nil {
				br := slices.Clone(*item.BindingRule)
				it.BindingRule = &br
			}
			if len(item.CountryCodes) > 0 {
				it.CountryCodes = slices.Clone(item.CountryCodes)
			}
			cp.Providers[i] = &it
		}
	}
	if len(src.RedirectUris) > 0 {
		cp.RedirectUris = slices.Clone(src.RedirectUris)
	}
	if len(src.GrantTypes) > 0 {
		cp.GrantTypes = slices.Clone(src.GrantTypes)
	}
	if len(src.Tags) > 0 {
		cp.Tags = slices.Clone(src.Tags)
	}
	if len(src.TokenFields) > 0 {
		cp.TokenFields = slices.Clone(src.TokenFields)
	}
	if len(src.OtherDomains) > 0 {
		cp.OtherDomains = slices.Clone(src.OtherDomains)
	}
	if len(src.Scopes) > 0 {
		cp.Scopes = make([]*schema.ScopeItem, len(src.Scopes))
		for i, s := range src.Scopes {
			if s == nil {
				continue
			}
			sc := *s
			if len(s.Tools) > 0 {
				sc.Tools = slices.Clone(s.Tools)
			}
			cp.Scopes[i] = &sc
		}
	}
	if len(src.SigninMethods) > 0 {
		cp.SigninMethods = make([]*schema.SigninMethod, len(src.SigninMethods))
		for i, m := range src.SigninMethods {
			if m != nil {
				mc := *m
				cp.SigninMethods[i] = &mc
			}
		}
	}
	if len(src.SignupItems) > 0 {
		cp.SignupItems = make([]*schema.SignupItem, len(src.SignupItems))
		for i, s := range src.SignupItems {
			if s != nil {
				sc := *s
				if len(s.Options) > 0 {
					sc.Options = slices.Clone(s.Options)
				}
				cp.SignupItems[i] = &sc
			}
		}
	}
	if len(src.SigninItems) > 0 {
		cp.SigninItems = make([]*schema.SigninItem, len(src.SigninItems))
		for i, s := range src.SigninItems {
			if s != nil {
				sc := *s
				cp.SigninItems[i] = &sc
			}
		}
	}
	if len(src.SamlAttributes) > 0 {
		cp.SamlAttributes = make([]*schema.SamlItem, len(src.SamlAttributes))
		for i, s := range src.SamlAttributes {
			if s != nil {
				sc := *s
				cp.SamlAttributes[i] = &sc
			}
		}
	}
	if len(src.TokenAttributes) > 0 {
		cp.TokenAttributes = make([]*schema.JwtItem, len(src.TokenAttributes))
		for i, s := range src.TokenAttributes {
			if s != nil {
				sc := *s
				cp.TokenAttributes[i] = &sc
			}
		}
	}
	if len(src.CustomScopes) > 0 {
		cp.CustomScopes = make([]*schema.ScopeDescription, len(src.CustomScopes))
		for i, s := range src.CustomScopes {
			if s != nil {
				sc := *s
				cp.CustomScopes[i] = &sc
			}
		}
	}
	if src.ThemeData != nil {
		td := *src.ThemeData
		cp.ThemeData = &td
	}
	if db != nil {
		cp.Init(db)
	}
	return &cp
}

func cloneProvider(src *schema.Provider, db orm.DB) *schema.Provider {
	cp := *src
	if len(src.UserMapping) > 0 {
		cp.UserMapping = maps.Clone(src.UserMapping)
	}
	if len(src.HttpHeaders) > 0 {
		cp.HttpHeaders = maps.Clone(src.HttpHeaders)
	}
	if src.Id_ != "" {
		cp.SetKey(nil)
	}
	if db != nil {
		cp.Init(db)
	}
	return &cp
}

func cloneOrganization(src *schema.Organization, db orm.DB) *schema.Organization {
	cp := *src
	if len(src.PasswordOptions) > 0 {
		cp.PasswordOptions = slices.Clone(src.PasswordOptions)
	}
	if len(src.CountryCodes) > 0 {
		cp.CountryCodes = slices.Clone(src.CountryCodes)
	}
	if len(src.UserTypes) > 0 {
		cp.UserTypes = slices.Clone(src.UserTypes)
	}
	if len(src.Tags) > 0 {
		cp.Tags = slices.Clone(src.Tags)
	}
	if len(src.Languages) > 0 {
		cp.Languages = slices.Clone(src.Languages)
	}
	if src.ThemeData != nil {
		td := *src.ThemeData
		cp.ThemeData = &td
	}
	if len(src.NavItems) > 0 {
		cp.NavItems = slices.Clone(src.NavItems)
	}
	if len(src.UserNavItems) > 0 {
		cp.UserNavItems = slices.Clone(src.UserNavItems)
	}
	if len(src.WidgetItems) > 0 {
		cp.WidgetItems = slices.Clone(src.WidgetItems)
	}
	if len(src.MfaItems) > 0 {
		cp.MfaItems = make([]*schema.MfaItem, len(src.MfaItems))
		for i, m := range src.MfaItems {
			if m != nil {
				mc := *m
				cp.MfaItems[i] = &mc
			}
		}
	}
	if len(src.AccountItems) > 0 {
		cp.AccountItems = make([]*schema.AccountItem, len(src.AccountItems))
		for i, a := range src.AccountItems {
			if a != nil {
				ac := *a
				cp.AccountItems[i] = &ac
			}
		}
	}
	if len(src.LdapAttributes) > 0 {
		cp.LdapAttributes = slices.Clone(src.LdapAttributes)
	}
	if src.Id_ != "" {
		cp.SetKey(nil)
	}
	if db != nil {
		cp.Init(db)
	}
	return &cp
}

func cachedGetAppByClientId(ctx context.Context, db orm.DB, clientId string) (*schema.Application, bool) {
	c := activeCache.Load()
	if c == nil || clientId == "" {
		return nil, false
	}
	l1Key, l2Key := appCacheKeys(db, clientId)
	e, ok := c.getEntry(ctx, l1Key, l2Key)
	if !ok {
		return nil, false
	}
	if e.app != nil {
		return cloneApplication(e.app, db), true
	}
	var app schema.Application
	if err := json.Unmarshal(e.data, &app); err != nil {
		return nil, false
	}
	// Populate typed template in L1 so subsequent hits avoid json.Unmarshal.
	tmpl := cloneApplication(&app, nil)
	e.app = tmpl
	c.setL1Entry(l1Key, e)
	app.Init(db)
	return &app, true
}

func cachePutAppByClientId(ctx context.Context, db orm.DB, clientId string, app *schema.Application) {
	c := activeCache.Load()
	if c == nil || clientId == "" || app == nil {
		return
	}
	// Strip transient enriched pointers so we never cache stale sub-documents.
	tmpl := cloneApplication(app, nil)
	l1Key, l2Key := appCacheKeys(db, clientId)
	var raw []byte
	if c.l2 != nil {
		var err error
		raw, err = json.Marshal(tmpl)
		if err != nil {
			return
		}
		c.l2.Set(ctx, l2Key, raw, c.ttl)
	}
	c.setL1Entry(l1Key, cacheEntry{data: raw, app: tmpl, expiresAt: time.Now().Add(c.ttl)})
}

func cachedGetProvider(ctx context.Context, db orm.DB, owner, name string) (*schema.Provider, bool) {
	c := activeCache.Load()
	if c == nil || owner == "" || name == "" {
		return nil, false
	}
	l1Key, l2Key := providerCacheKeys(db, owner, name)
	e, ok := c.getEntry(ctx, l1Key, l2Key)
	if !ok {
		return nil, false
	}
	if e.prov != nil {
		return cloneProvider(e.prov, db), true
	}
	var p schema.Provider
	if err := json.Unmarshal(e.data, &p); err != nil {
		return nil, false
	}
	tmpl := cloneProvider(&p, nil)
	e.prov = tmpl
	c.setL1Entry(l1Key, e)
	p.Init(db)
	return &p, true
}

func cachePutProvider(ctx context.Context, db orm.DB, owner, name string, p *schema.Provider) {
	c := activeCache.Load()
	if c == nil || owner == "" || name == "" || p == nil {
		return
	}
	tmpl := cloneProvider(p, nil)
	l1Key, l2Key := providerCacheKeys(db, owner, name)
	var raw []byte
	if c.l2 != nil {
		var err error
		raw, err = json.Marshal(tmpl)
		if err != nil {
			return
		}
		c.l2.Set(ctx, l2Key, raw, c.ttl)
	}
	c.setL1Entry(l1Key, cacheEntry{data: raw, prov: tmpl, expiresAt: time.Now().Add(c.ttl)})
}

func cachedGetOrgByName(ctx context.Context, db orm.DB, name string) (*schema.Organization, bool) {
	c := activeCache.Load()
	if c == nil || name == "" {
		return nil, false
	}
	l1Key, l2Key := orgCacheKeys(db, name)
	e, ok := c.getEntry(ctx, l1Key, l2Key)
	if !ok {
		return nil, false
	}
	if e.org != nil {
		return cloneOrganization(e.org, db), true
	}
	var o schema.Organization
	if err := json.Unmarshal(e.data, &o); err != nil {
		return nil, false
	}
	tmpl := cloneOrganization(&o, nil)
	e.org = tmpl
	c.setL1Entry(l1Key, e)
	o.Init(db)
	return &o, true
}

func cachePutOrgByName(ctx context.Context, db orm.DB, name string, o *schema.Organization) {
	c := activeCache.Load()
	if c == nil || name == "" || o == nil {
		return
	}
	tmpl := cloneOrganization(o, nil)
	l1Key, l2Key := orgCacheKeys(db, name)
	var raw []byte
	if c.l2 != nil {
		var err error
		raw, err = json.Marshal(tmpl)
		if err != nil {
			return
		}
		c.l2.Set(ctx, l2Key, raw, c.ttl)
	}
	c.setL1Entry(l1Key, cacheEntry{data: raw, org: tmpl, expiresAt: time.Now().Add(c.ttl)})
}

// FindLinkedProvider resolves a single sign-in-enabled provider link on app
// matching name (by exact record name first, falling back to case-insensitive
// provider type), filtering candidates with accept when non-nil. On an exact
// link-name match (the standard case for `provider=provider-google`), this
// performs 1 lookup instead of N+1 queries across every linked provider.
func FindLinkedProvider(ctx context.Context, db orm.DB, app *schema.Application, name string, accept func(*schema.Provider) bool) (*schema.Provider, error) {
	if app == nil || name == "" {
		return nil, nil
	}
	allowed := func(p *schema.Provider) bool {
		return p != nil && (accept == nil || accept(p))
	}
	// Fast path: exact link name match (e.g. "provider-google").
	for _, item := range app.Providers {
		if item == nil || !item.CanSignIn || item.Name != name {
			continue
		}
		p := item.Provider
		if p == nil {
			var err error
			p, err = linked(ctx, db, item)
			if err != nil {
				return nil, err
			}
			if p != nil {
				item.Provider = p
			}
		}
		if allowed(p) {
			return p, nil
		}
	}
	// Fallback: resolve sign-in links by provider type (e.g. "google").
	for _, item := range app.Providers {
		if item == nil || !item.CanSignIn || item.Name == "" {
			continue
		}
		p := item.Provider
		if p == nil {
			var err error
			p, err = linked(ctx, db, item)
			if err != nil {
				return nil, err
			}
			if p == nil {
				continue
			}
			item.Provider = p
		}
		if allowed(p) && strings.EqualFold(p.Type, name) {
			return p, nil
		}
	}
	return nil, nil
}
