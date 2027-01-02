// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kv "hanzo.ai/kv"
	"hanzo.ai/orm"

	"hanzo.ai/iam/pkg/schema"
)

type memKV struct {
	mu   sync.Mutex
	data map[string][]byte
	gets atomic.Int64
	sets atomic.Int64
	dels atomic.Int64
}

func newMemKV() *memKV {
	return &memKV{data: make(map[string][]byte)}
}

func (m *memKV) Get(_ context.Context, key string) ([]byte, bool) {
	m.gets.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.data[key]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, true
}

func (m *memKV) Set(_ context.Context, key string, val []byte, _ time.Duration) {
	m.sets.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(val))
	copy(cp, val)
	m.data[key] = cp
}

func (m *memKV) Del(_ context.Context, keys ...string) {
	m.dels.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.data, k)
	}
}

func TestHotCache_ApplicationAndProviderL1L2AndInvalidation(t *testing.T) {
	db, err := Open("sqlite", ":memory:", "")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	l2 := newMemKV()
	EnableCache(time.Minute, l2)
	t.Cleanup(func() {
		DisableCache()
		UseKV(nil)
	})

	ctx := context.Background()
	prov := orm.New[schema.Provider](db)
	prov.Owner = "admin"
	prov.Name = "provider-google"
	prov.Type = "Google"
	prov.ClientId = "google-client-1"
	prov.SetId("admin/provider-google")
	if err := prov.CreateCtx(ctx); err != nil {
		t.Fatalf("create provider: %v", err)
	}

	app := orm.New[schema.Application](db)
	app.Owner = "admin"
	app.Name = "hanzo-app"
	app.ClientId = "hanzo-app"
	app.Organization = "hanzo"
	app.RedirectUris = []string{"https://hanzo.app/auth/callback"}
	app.Providers = []*schema.ProviderItem{
		{Name: "provider-google", CanSignIn: true},
	}
	app.SetId("admin/hanzo-app")
	if err := app.CreateCtx(ctx); err != nil {
		t.Fatalf("create app: %v", err)
	}

	// First read misses L1+L2, populates both.
	got1, err := GetApplicationByClientId(ctx, db, "hanzo-app")
	if err != nil || got1 == nil || got1.ClientId != "hanzo-app" {
		t.Fatalf("first GetApplicationByClientId = (%v, %v)", got1, err)
	}
	if l2.sets.Load() != 1 {
		t.Fatalf("expected 1 L2 set after first app read, got %d", l2.sets.Load())
	}

	// Mutating the returned app's Providers slice must NOT pollute L1.
	got1.Providers[0].Provider = prov

	// Second read hits L1 (no additional L2 get).
	l2GetsBefore := l2.gets.Load()
	got2, err := GetApplicationByClientId(ctx, db, "hanzo-app")
	if err != nil || got2 == nil {
		t.Fatalf("second GetApplicationByClientId = (%v, %v)", got2, err)
	}
	if l2.gets.Load() != l2GetsBefore {
		t.Fatalf("expected L1 hit without L2 get, L2 gets increased from %d to %d", l2GetsBefore, l2.gets.Load())
	}
	if got2.Providers[0].Provider != nil {
		t.Fatalf("cached app leaked mutated transient Provider pointer")
	}

	// Clear L1 only -> next read must hit L2 KV without hitting DB.
	activeCache.Load().mu.Lock()
	activeCache.Load().l1 = make(map[string]cacheEntry)
	activeCache.Load().mu.Unlock()
	got3, err := GetApplicationByClientId(ctx, db, "hanzo-app")
	if err != nil || got3 == nil || got3.ClientId != "hanzo-app" {
		t.Fatalf("L2 GetApplicationByClientId = (%v, %v)", got3, err)
	}
	if l2.gets.Load() != l2GetsBefore+1 {
		t.Fatalf("expected L2 hit after L1 clear, got %d L2 gets", l2.gets.Load())
	}

	// FindLinkedProvider resolves provider-google directly and populates cache.
	p1, _ := FindLinkedProvider(ctx, db, got3, "provider-google", nil)
	if p1 == nil || p1.ClientId != "google-client-1" {
		t.Fatalf("FindLinkedProvider exact match = %+v", p1)
	}
	p2, _ := FindLinkedProvider(ctx, db, got3, "google", nil)
	if p2 == nil || p2.ClientId != "google-client-1" {
		t.Fatalf("FindLinkedProvider type match = %+v", p2)
	}

	// InvalidateApplication evicts both L1 and L2 so updates are immediately visible.
	app.RedirectUris = []string{"https://hanzo.app/auth/callback", "hanzo://oauth/callback"}
	if err := app.UpdateCtx(ctx); err != nil {
		t.Fatalf("update app: %v", err)
	}
	InvalidateApplication(ctx, db, "hanzo-app")
	got4, err := GetApplicationByClientId(ctx, db, "hanzo-app")
	if err != nil || got4 == nil || len(got4.RedirectUris) != 2 {
		t.Fatalf("post-invalidation app = %+v, err=%v", got4, err)
	}

	// InvalidateProvider evicts both L1 and L2.
	prov.ClientId = "google-client-2"
	if err := prov.UpdateCtx(ctx); err != nil {
		t.Fatalf("update provider: %v", err)
	}
	InvalidateProvider(ctx, db, "admin", "provider-google")
	p3, err := GetProvider(ctx, db, "admin", "provider-google")
	if err != nil || p3 == nil || p3.ClientId != "google-client-2" {
		t.Fatalf("post-invalidation provider = %+v, err=%v", p3, err)
	}
}

func TestHotCache_ProviderCloneAndOrganizationL1L2Invalidation(t *testing.T) {
	db, err := Open("sqlite", ":memory:", "")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	l2 := newMemKV()
	EnableCache(time.Minute, l2)
	t.Cleanup(func() {
		DisableCache()
		UseKV(nil)
	})

	ctx := context.Background()
	prov := orm.New[schema.Provider](db)
	prov.Owner = "admin"
	prov.Name = "provider-github"
	prov.Type = "GitHub"
	prov.ClientId = "gh-1"
	prov.UserMapping = map[string]string{"email": "mail"}
	prov.HttpHeaders = map[string]string{"X-Org": "hanzo"}
	prov.SetId("admin/provider-github")
	if err := prov.CreateCtx(ctx); err != nil {
		t.Fatalf("create provider: %v", err)
	}

	p1, err := GetProvider(ctx, db, "admin", "provider-github")
	if err != nil || p1 == nil || p1.ClientId != "gh-1" {
		t.Fatalf("first GetProvider = (%+v, %v)", p1, err)
	}
	// Mutating maps on the returned copy must NOT mutate the L1 cached template.
	p1.UserMapping["email"] = "mutated"
	p1.HttpHeaders["X-Org"] = "mutated"
	p2, err := GetProvider(ctx, db, "admin", "provider-github")
	if err != nil || p2 == nil || p2.UserMapping["email"] != "mail" || p2.HttpHeaders["X-Org"] != "hanzo" {
		t.Fatalf("L1 provider leaked mutation: %+v", p2)
	}

	org := orm.New[schema.Organization](db)
	org.Owner = "admin"
	org.Name = "hanzo"
	org.DisplayName = "Hanzo"
	org.PasswordType = "argon2id"
	org.Tags = []string{"brand"}
	org.ThemeData = &schema.ThemeData{ColorPrimary: "#ffffff"}
	org.MfaItems = []*schema.MfaItem{{Name: "totp", Rule: "Optional"}}
	org.SetId("admin/hanzo")
	if err := org.CreateCtx(ctx); err != nil {
		t.Fatalf("create org: %v", err)
	}

	setsBefore := l2.sets.Load()
	o1, err := GetOrganizationByName(ctx, db, "hanzo")
	if err != nil || o1 == nil || o1.DisplayName != "Hanzo" {
		t.Fatalf("first GetOrganizationByName = (%+v, %v)", o1, err)
	}
	if l2.sets.Load() != setsBefore+1 {
		t.Fatalf("expected L2 set for org, got %d -> %d", setsBefore, l2.sets.Load())
	}
	// Mutate returned org slices/pointers -> must not leak into L1.
	o1.Tags[0] = "tampered"
	o1.ThemeData.ColorPrimary = "#000000"
	o1.MfaItems[0].Rule = "Required"

	getsBefore := l2.gets.Load()
	o2, err := GetOrganizationByName(ctx, db, "hanzo")
	if err != nil || o2 == nil {
		t.Fatalf("second GetOrganizationByName = (%+v, %v)", o2, err)
	}
	if l2.gets.Load() != getsBefore {
		t.Fatalf("expected L1 org hit without L2 get, gets %d -> %d", getsBefore, l2.gets.Load())
	}
	if o2.Tags[0] != "brand" || o2.ThemeData.ColorPrimary != "#ffffff" || o2.MfaItems[0].Rule != "Optional" {
		t.Fatalf("L1 org leaked mutation: tags=%v theme=%+v mfa=%+v", o2.Tags, o2.ThemeData, o2.MfaItems[0])
	}

	// Clear L1 -> must serve from L2 KV and preserve usable Key().
	activeCache.Load().mu.Lock()
	activeCache.Load().l1 = make(map[string]cacheEntry)
	activeCache.Load().mu.Unlock()
	o3, err := GetOrganizationByName(ctx, db, "hanzo")
	if err != nil || o3 == nil || o3.PasswordType != "argon2id" {
		t.Fatalf("L2 GetOrganizationByName = (%+v, %v)", o3, err)
	}
	if l2.gets.Load() != getsBefore+1 {
		t.Fatalf("expected L2 org hit after L1 clear, gets=%d", l2.gets.Load())
	}
	if gotKey := o3.Key().Encode(); gotKey != "admin/hanzo" {
		t.Fatalf("L2 cached org Key().Encode() = %q, want admin/hanzo", gotKey)
	}

	// Update + InvalidateOrganization immediately surfaces new value.
	org.DisplayName = "Hanzo AI"
	if err := org.UpdateCtx(ctx); err != nil {
		t.Fatalf("update org: %v", err)
	}
	InvalidateOrganization(ctx, db, "hanzo")
	o4, err := GetOrganizationByName(ctx, db, "hanzo")
	if err != nil || o4 == nil || o4.DisplayName != "Hanzo AI" {
		t.Fatalf("post-invalidation org = (%+v, %v), want DisplayName=Hanzo AI", o4, err)
	}
}

func TestEnrichProviders_ParallelAndDeduplicated(t *testing.T) {
	db, err := Open("sqlite", ":memory:", "")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	l2 := newMemKV()
	EnableCache(time.Minute, l2)
	t.Cleanup(func() {
		DisableCache()
		UseKV(nil)
	})

	ctx := context.Background()
	for _, spec := range []struct{ name, typ, cid string }{
		{"provider-google", "Google", "g-cid"},
		{"provider-github", "GitHub", "gh-cid"},
		{"provider-apple", "Apple", "ap-cid"},
		{"provider-discord", "Discord", "dc-cid"},
	} {
		p := orm.New[schema.Provider](db)
		p.Owner, p.Name, p.Category, p.Type, p.ClientId = "admin", spec.name, "OAuth", spec.typ, spec.cid
		p.SetId("admin/" + spec.name)
		if err := p.CreateCtx(ctx); err != nil {
			t.Fatalf("create %s: %v", spec.name, err)
		}
	}

	inlineWeb3 := &schema.Provider{Type: "Web3Onboard", Category: "Web3"}
	app := &schema.Application{
		Owner: "admin",
		Name:  "hanzo-app",
		Providers: []*schema.ProviderItem{
			{Name: "provider-google", CanSignIn: true},
			{Name: "provider-github", CanSignIn: true},
			{Name: "provider-apple", CanSignIn: true},
			{Name: "provider-discord", CanSignIn: true},
			{Name: "provider-google", CanSignUp: true}, // duplicate link
			{Name: "provider-inline", CanSignIn: true, Provider: inlineWeb3},
		},
	}

	if err := EnrichProviders(ctx, db, app); err != nil {
		t.Fatalf("cold EnrichProviders: %v", err)
	}
	if app.Providers[0].Provider == nil || app.Providers[0].Provider.ClientId != "g-cid" ||
		app.Providers[1].Provider == nil || app.Providers[1].Provider.ClientId != "gh-cid" ||
		app.Providers[2].Provider == nil || app.Providers[2].Provider.ClientId != "ap-cid" ||
		app.Providers[3].Provider == nil || app.Providers[3].Provider.ClientId != "dc-cid" {
		t.Fatalf("unexpected enriched providers: %+v", app.Providers)
	}
	if app.Providers[4].Provider == nil || app.Providers[4].Provider.ClientId != "g-cid" {
		t.Fatalf("duplicate provider link not populated: %+v", app.Providers[4])
	}
	if app.Providers[0].Provider == app.Providers[4].Provider {
		t.Fatal("duplicate provider links aliased the same *schema.Provider pointer")
	}
	if app.Providers[5].Provider != inlineWeb3 {
		t.Fatal("missing DB provider overwrote pre-populated inline Provider")
	}

	// Warm pass hits L1 cache for all 4 DB providers without touching L2.
	getsBefore := l2.gets.Load()
	warmApp := &schema.Application{
		Owner: "admin",
		Name:  "hanzo-app",
		Providers: []*schema.ProviderItem{
			{Name: "provider-google", CanSignIn: true},
			{Name: "provider-github", CanSignIn: true},
			{Name: "provider-apple", CanSignIn: true},
			{Name: "provider-discord", CanSignIn: true},
		},
	}
	if err := EnrichProviders(ctx, db, warmApp); err != nil {
		t.Fatalf("warm EnrichProviders: %v", err)
	}
	if l2.gets.Load() != getsBefore {
		t.Fatalf("expected warm EnrichProviders to hit L1, L2 gets %d -> %d", getsBefore, l2.gets.Load())
	}
}

func TestNormalizeKVURL(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		want      string
		wantErr   bool
		parseV922 bool
	}{
		{
			name: "pure pq zap passed untouched",
			in:   "zap+pq://127.0.0.1:9999/0?tls_dir=/etc/hanzo/pq-zap-tls&server_name=hanzod.internal",
			want: "zap+pq://127.0.0.1:9999/0?tls_dir=/etc/hanzo/pq-zap-tls&server_name=hanzod.internal",
		},
		{
			name: "zap+purepq passed untouched",
			in:   "  zap+purepq://127.0.0.1:9999/2  ",
			want: "zap+purepq://127.0.0.1:9999/2",
		},
		{
			name: "zap passed untouched",
			in:   "zap://127.0.0.1:9999",
			want: "zap://127.0.0.1:9999",
		},
		{
			name:      "kv passed untouched",
			in:        "kv://:secret@127.0.0.1:6379/1",
			want:      "kv://:secret@127.0.0.1:6379/1",
			parseV922: true,
		},
		{
			name:      "kvs passed untouched",
			in:        "kvs://kv.internal:6379/0",
			want:      "kvs://kv.internal:6379/0",
			parseV922: true,
		},
		{
			name:      "legacy valkey mapped to kv",
			in:        "valkey://:secret@kv.internal:6379/1",
			want:      "kv://:secret@kv.internal:6379/1",
			parseV922: true,
		},
		{
			name:      "legacy valkeys mapped to kvs",
			in:        "valkeys://kv.internal:6379/2",
			want:      "kvs://kv.internal:6379/2",
			parseV922: true,
		},
		{
			name:    "empty rejected",
			in:      "   ",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeKVURL(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeKVURL(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeKVURL(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeKVURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.parseV922 {
				if _, err := kv.ParseURL(got); err != nil {
					t.Fatalf("kv.ParseURL(%q) failed: %v", got, err)
				}
			}
		})
	}
}

func BenchmarkFindLinkedProvider(b *testing.B) {
	ctx := context.Background()
	db, err := Open("sqlite", ":memory:", "")
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()

	prov := orm.New[schema.Provider](db)
	prov.Owner = "admin"
	prov.Name = "provider-google"
	prov.Type = "Google"
	prov.Category = "OAuth"
	prov.ClientId = "cid"
	prov.SetId("admin/provider-google")
	if err := prov.CreateCtx(ctx); err != nil {
		b.Fatalf("create provider: %v", err)
	}

	app := orm.New[schema.Application](db)
	app.Owner = "admin"
	app.Name = "hanzo-app"
	app.ClientId = "hanzo-app"
	app.Organization = "hanzo"
	app.Providers = []*schema.ProviderItem{
		{Name: "provider-google", CanSignUp: true, CanSignIn: true},
	}
	app.SetId("admin/hanzo-app")
	if err := app.CreateCtx(ctx); err != nil {
		b.Fatalf("create app: %v", err)
	}

	b.Run("uncached_db", func(b *testing.B) {
		DisableCache()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			a, err := GetApplicationByClientId(ctx, db, "hanzo-app")
			if err != nil || a == nil {
				b.Fatalf("app err=%v", err)
			}
			if p, _ := FindLinkedProvider(ctx, db, a, "provider-google", nil); p == nil {
				b.Fatal("provider nil")
			}
		}
	})
	b.Run("cached_L1", func(b *testing.B) {
		EnableCache(time.Minute, nil)
		defer DisableCache()
		a0, _ := GetApplicationByClientId(ctx, db, "hanzo-app")
		_, _ = FindLinkedProvider(ctx, db, a0, "provider-google", nil)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			a, err := GetApplicationByClientId(ctx, db, "hanzo-app")
			if err != nil || a == nil {
				b.Fatalf("app err=%v", err)
			}
			if p, _ := FindLinkedProvider(ctx, db, a, "provider-google", nil); p == nil {
				b.Fatal("provider nil")
			}
		}
	})
}
