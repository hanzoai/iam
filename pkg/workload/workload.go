// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package workload is the native IAM client for an audience-bound pod assertion.
//
// Internal token exchanges prefer Pure-PQ ZAP (zap+pq://, e.g. HANZO_IAM_ZAP_URL
// or zap+pq://iam.zt:9653 when a Pure-PQ mTLS bundle is mounted) over plaintext
// HTTP.
package workload

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"hanzo.ai/iam/pkg/zapclient"
)

const (
	// EnvZAPURL is the preferred Pure-PQ ZAP endpoint for internal pod workload
	// token exchanges (e.g. zap+pq://iam.zt:9653).
	EnvZAPURL = "HANZO_IAM_ZAP_URL"

	// DefaultZAPURL is used by Pod when a Pure-PQ mTLS bundle is mounted and no
	// explicit HANZO_IAM_ZAP_URL / HANZO_IAM_URL override is set.
	DefaultZAPURL = "zap+pq://iam.zt:9653"
)

type Token struct {
	AccessToken string    `json:"access_token"`
	ExpiresIn   int64     `json:"expires_in"`
	Expiry      time.Time `json:"-"`
}

// Exchange uses the native RFC 7523 grant. When issuer uses a ZAP scheme
// (zap+pq://, zap+purepq://, zap+unix://, or zap://) and client is nil, it
// dials Pure-PQ ZAP-HTTP (zap-proto.io/http). A refusal never includes the
// response body in its error: token responses carry credentials.
func Exchange(ctx context.Context, issuer, assertion string, client *http.Client) (*Token, error) {
	return exchangeWithTLS(ctx, issuer, assertion, client, nil)
}

// ExchangeZAP exchanges a workload assertion directly over Pure-PQ ZAP-HTTP
// with an optional explicit Pure-PQ TLS config (nil loads the default bundle).
func ExchangeZAP(ctx context.Context, zapEndpoint, assertion string, tlsCfg *tls.Config) (*Token, error) {
	if !zapclient.IsZAPURL(zapEndpoint) {
		zapEndpoint = "zap+pq://" + strings.TrimSpace(zapEndpoint)
	}
	return exchangeWithTLS(ctx, zapEndpoint, assertion, nil, tlsCfg)
}

func exchangeWithTLS(ctx context.Context, issuer, assertion string, client *http.Client, tlsCfg *tls.Config) (*Token, error) {
	target := strings.TrimSpace(issuer)
	cleanup := func() {}
	if zapclient.IsZAPURL(target) && client == nil {
		var err error
		target, client, cleanup, err = zapclient.NewHTTPClient(target, tlsCfg, 15*time.Second)
		if err != nil {
			return nil, fmt.Errorf("IAM workload ZAP exchange: %w", err)
		}
		defer cleanup()
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {strings.TrimSpace(assertion)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(target, "/")+"/v1/iam/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("IAM workload exchange unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("IAM workload exchange answered HTTP %d", res.StatusCode)
	}
	var t Token
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t) != nil || t.AccessToken == "" {
		return nil, fmt.Errorf("IAM workload exchange returned no token")
	}
	t.Expiry = time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
	return &t, nil
}

// Pod exchanges the kubelet's rotated, audience-bound assertion. No separate
// client secret is issued to the workload.
//
// Endpoint precedence:
//  1. HANZO_IAM_ZAP_URL (Pure-PQ ZAP, e.g. zap+pq://iam.zt:9653)
//  2. HANZO_IAM_URL (supports both zap+pq:// and https://)
//  3. zap+pq://iam.zt:9653 when a Pure-PQ mTLS bundle is mounted
//  4. https://hanzo.ai fallback
func Pod(ctx context.Context) (*Token, error) {
	file := os.Getenv("HANZO_SA_TOKEN")
	if file == "" {
		file = "/var/run/secrets/hanzo/iam/token"
	}
	issuer := strings.TrimSpace(os.Getenv(EnvZAPURL))
	if issuer == "" {
		issuer = strings.TrimSpace(os.Getenv("HANZO_IAM_URL"))
	}
	if issuer == "" {
		if zapclient.HasDefaultPQTLS() {
			issuer = DefaultZAPURL
		} else {
			issuer = "https://hanzo.ai"
		}
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read native workload assertion: %w", err)
	}
	return Exchange(ctx, issuer, string(b), nil)
}
