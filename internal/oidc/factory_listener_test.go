// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/mldsa"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/ci/factoryrelease/releasetest"
	"zap-proto.io/zip"
)

func TestFactoryExchangePrivateListener(t *testing.T) {
	f := exchangeTest(t)
	for _, path := range []string{factoryExchangePath, "/iam/factory/workload/exchange"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader("invalid"))
		r.Header.Set("Content-Type", zip.CallContentType)
		r.Host = fr.IAMAuthority
		resp, _ := do(t, f.public, r)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("public listener returned %d", resp.StatusCode)
		}
	}
	ctx := t.Context()
	starts := 0
	ordinary := func(context.Context) error { starts++; return nil }
	if err := WithFactoryExchange(ctx, f.db, nil, ordinary); err != nil || starts != 1 {
		t.Fatal("ordinary IAM startup changed")
	}
	cert := releasetest.NewPKI(t)
	cfg := f.cfg
	cfg.TLS = cert(fr.IAMSAN)
	listen := func(address string) net.Listener {
		t.Helper()
		ln, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	held := listen("127.0.0.1:0")
	cfg.Bind = held.Addr().(*net.TCPAddr).AddrPort()
	if err := WithFactoryExchange(ctx, f.db, &cfg, ordinary); err == nil || starts != 1 {
		t.Fatal("bind failure ignored")
	}
	held.Close()
	for _, invalid := range []func(*FactoryExchangeConfig){
		func(c *FactoryExchangeConfig) { c.TLS = nil },
		func(c *FactoryExchangeConfig) { c.TLS = cert(fr.GitSAN) },
		func(c *FactoryExchangeConfig) { c.TLS = cert(fr.IAMSAN, "alias") },
		func(c *FactoryExchangeConfig) {
			c.TLS = cert(fr.IAMSAN)
			c.TLS.Certificates[0].PrivateKey = cfg.TLS.Certificates[0].PrivateKey
		},
		func(c *FactoryExchangeConfig) { c.Bind = netip.MustParseAddrPort("0.0.0.0:9653") },
		func(c *FactoryExchangeConfig) { c.Bind = netip.MustParseAddrPort("203.0.113.10:9653") },
		func(c *FactoryExchangeConfig) { c.GitClientID = cfg.CloudClientID },
		func(c *FactoryExchangeConfig) { c.CloudClientID = "other" },
		func(c *FactoryExchangeConfig) { c.SigningKeys = nil },
		func(c *FactoryExchangeConfig) {
			c.SigningKeys = func(context.Context, string) (map[string]*mldsa.PublicKey, error) { return nil, nil }
		},
	} {
		c := cfg
		invalid(&c)
		if err := WithFactoryExchange(ctx, f.db, &c, ordinary); err == nil || starts != 1 {
			t.Fatal("incomplete enrollment started")
		}
	}
	t.Run("ambiguous account", func(t *testing.T) {
		t.Setenv(envWorkloads, `{"hanzo:cloud":"hanzo","hanzo:git":"hanzo","other:git":"hanzo"}`)
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("ambiguous subject accepted")
		}
	})
	t.Run("alias", func(t *testing.T) {
		installIssuerResolver(t, "https://hanzo.ai", "")
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("alias issuer accepted")
		}
	})
	t.Run("unregistered cluster", func(t *testing.T) {
		t.Setenv(envClusters, "")
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("unregistered cluster accepted")
		}
	})
	t.Run("ambiguous cluster", func(t *testing.T) {
		t.Setenv(envClusters, `{"https://cluster.example":{"jwks_uri":"https://unused.invalid/jwks"},"https://cluster.example/":{"jwks_uri":"https://unused.invalid/jwks"}}`)
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("ambiguous issuer accepted")
		}
	})
	t.Run("cluster pin", func(t *testing.T) {
		t.Setenv(releaseIssuerEnv, "")
		if _, err := newFactoryExchange(ctx, f.db, cfg); err == nil {
			t.Fatal("missing issuer accepted")
		}
	})
	stopped := errors.New("ordinary server stopped")
	err := WithFactoryExchange(ctx, f.db, &cfg, func(context.Context) error {
		probe, e := net.Listen("tcp", cfg.Bind.String())
		if e == nil {
			probe.Close()
			t.Error("private listener absent")
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatalf("lost startup failure: %v", err)
	}
	listen(cfg.Bind.String()).Close()
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := WithFactoryExchange(live, f.db, &cfg, func(serving context.Context) error {
		cancel()
		<-serving.Done()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	listen(cfg.Bind.String()).Close()
}

func TestFactoryExchangeEnvelope(t *testing.T) {
	var r fasthttp.Request
	r.Header.SetMethod(http.MethodPost)
	r.Header.SetHost(fr.IAMAuthority)
	r.Header.SetContentType(zip.CallContentType)
	r.SetRequestURI(factoryExchangePath)
	r.SetBodyString("typed call")
	if !validExchangeEnvelope(&r) {
		t.Fatal("valid envelope refused")
	}
	for _, header := range []string{"Authorization", "Cookie", "X-Forwarded-Host", "X-Client-Cert", "X-API-Key"} {
		r.Header.Set(header, "example")
		if validExchangeEnvelope(&r) {
			t.Fatalf("unexpected header %s accepted", header)
		}
		r.Header.Del(header)
	}
	for _, path := range []string{"/iam/factory/workload/exchange", zip.CallPath + submitScope, factoryExchangePath + "?x"} {
		r.SetRequestURI(path)
		if validExchangeEnvelope(&r) {
			t.Fatal("alternate path accepted")
		}
	}
	r.SetRequestURI(factoryExchangePath)
	r.Header.SetHost("hanzo.id")
	if validExchangeEnvelope(&r) {
		t.Fatal("public listener host accepted")
	}
	r.Header.SetHost(fr.IAMAuthority)
	r.Header.SetContentType("application/json")
	if validExchangeEnvelope(&r) {
		t.Fatal("JSON accepted")
	}
}
