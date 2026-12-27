// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package zapclient provides a shared Pure-PQ mTLS 1.3 ZAP-HTTP transport
// (zap-proto.io/http) implementing net/http.RoundTripper for IAM's internal
// workload token, provisioning, and DID chain RPC clients.
//
// Policy:
//   - zap+pq:// and zap+purepq:// enforce Pure-PQ mTLS 1.3 (TLS 1.3 +
//     MLKEM1024 + FIPS 204 ML-DSA leaf/CA via zap-proto.io/go/transport)
//     fail-closed.
//   - zap+unix:// dials a local Unix domain socket (kernel IPC).
//   - zap:// is refused when HANZO_ZAP_REQUIRE_PQ=true; otherwise upgrades to
//     Pure-PQ mTLS whenever a canonical PQ bundle is present.
package zapclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	DefaultPQTLSBundleDir = "/etc/hanzo/pq-zap-tls"
	DefaultServerName     = "hanzo-pq-zap.internal"
)

// IsZAPURL reports whether raw uses a ZAP URI scheme.
func IsZAPURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "zap+pq://") ||
		strings.HasPrefix(low, "zap+purepq://") ||
		strings.HasPrefix(low, "zap+unix://") ||
		strings.HasPrefix(low, "zap://")
}

// HasDefaultPQTLS reports whether a Pure-PQ mTLS bundle is configured via
// environment variables or present at the canonical mount path.
func HasDefaultPQTLS() bool {
	_, _, _, ok := resolveBundlePaths()
	return ok
}

// RoundTripper bridges net/http.Client calls onto a pooled zap-proto.io/http
// Transport over Pure-PQ mTLS 1.3 (or Unix socket).
type RoundTripper struct {
	tr   *zaphttp.Transport
	host string
}

// Close releases pooled idle ZAP connections.
func (rt *RoundTripper) Close() {
	if rt != nil && rt.tr != nil {
		rt.tr.CloseIdleConnections()
	}
}

// RoundTrip executes req over ZAP-HTTP and returns a standard *http.Response.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	fReq := fasthttp.AcquireRequest()
	fResp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(fReq)
	defer fasthttp.ReleaseResponse(fResp)

	target := *req.URL
	target.Scheme = "http"
	if target.Host == "" {
		target.Host = rt.host
	}
	fReq.SetRequestURI(target.String())
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	fReq.Header.SetMethod(method)
	for k, vals := range req.Header {
		for i, v := range vals {
			if i == 0 {
				fReq.Header.Set(k, v)
			} else {
				fReq.Header.Add(k, v)
			}
		}
	}
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("zapclient: read request body: %w", err)
		}
		fReq.SetBodyRaw(body)
	}

	if err := rt.tr.DoContext(req.Context(), fReq, fResp); err != nil {
		return nil, err
	}

	hdr := make(http.Header)
	for k, v := range fResp.Header.All() {
		hdr.Add(string(k), string(v))
	}
	bodyCopy := append([]byte(nil), fResp.Body()...)
	code := fResp.StatusCode()
	return &http.Response{
		StatusCode:    code,
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(bodyCopy)),
		ContentLength: int64(len(bodyCopy)),
		Request:       req,
	}, nil
}

// NewHTTPClient parses a ZAP endpoint (zap+pq://, zap+purepq://, zap+unix://,
// or zap://) and returns a rewritten HTTP base URL, a *http.Client backed by
// Pure-PQ ZAP-HTTP, and a close function for pooled connections.
func NewHTTPClient(rawEndpoint string, tlsOverride *tls.Config, timeout time.Duration) (baseURL string, cli *http.Client, closeFn func(), err error) {
	network, dialAddr, basePath, serverName, requirePQ, err := parseEndpoint(rawEndpoint)
	if err != nil {
		return "", nil, func() {}, err
	}

	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	var tlsCfg *tls.Config
	if network != "unix" {
		tlsCfg, err = resolveClientPQTLS(tlsOverride, serverName, requirePQ)
		if err != nil {
			return "", nil, func() {}, err
		}
	}

	tr := zaphttp.Dial(network, dialAddr)
	tr.SetDialTimeout(min(timeout, 5*time.Second))
	tr.SetReadTimeout(timeout)
	if tlsCfg != nil {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: min(timeout, 5*time.Second)},
			Config:    tlsCfg,
		}
		tr.SetDialContext(func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, netw, addr)
		})
	}

	host := dialAddr
	if network == "unix" {
		host = "iam.internal"
	}
	rt := &RoundTripper{tr: tr, host: host}
	baseURL = "http://" + host + strings.TrimRight(basePath, "/")
	return baseURL, &http.Client{Transport: rt, Timeout: timeout}, rt.Close, nil
}

func parseEndpoint(raw string) (network, dialAddr, basePath, serverName string, requirePQ bool, err error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	envRequirePQ := envBool("HANZO_ZAP_REQUIRE_PQ")

	switch {
	case strings.HasPrefix(low, "zap+purepq://"):
		requirePQ = true
		network = "tcp"
		s = "http://" + s[len("zap+purepq://"):]
	case strings.HasPrefix(low, "zap+pq://"):
		requirePQ = true
		network = "tcp"
		s = "http://" + s[len("zap+pq://"):]
	case strings.HasPrefix(low, "zap+unix://"):
		addr := strings.TrimSpace(s[len("zap+unix://"):])
		if addr == "" {
			return "", "", "", "", false, fmt.Errorf("zapclient: empty unix path in %q", raw)
		}
		return "unix", addr, "", "", false, nil
	case strings.HasPrefix(low, "zap://"):
		rest := strings.TrimSpace(s[len("zap://"):])
		if strings.HasPrefix(rest, "/") {
			return "unix", rest, "", "", false, nil
		}
		if envRequirePQ {
			return "", "", "", "", true, fmt.Errorf("zapclient: plain zap:// %q refused: %w", raw, transport.ErrPurePQRequired)
		}
		network = "tcp"
		requirePQ = false
		s = "http://" + rest
	default:
		return "", "", "", "", false, fmt.Errorf("zapclient: unsupported ZAP scheme in %q", raw)
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", "", requirePQ, fmt.Errorf("zapclient: parse %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", "", "", "", requirePQ, fmt.Errorf("zapclient: missing host in %q", raw)
	}
	dialAddr = u.Host
	if _, _, splitErr := net.SplitHostPort(dialAddr); splitErr != nil {
		dialAddr = net.JoinHostPort(u.Hostname(), "9653")
	}
	serverName = strings.TrimSpace(u.Query().Get("server_name"))
	return network, dialAddr, u.Path, serverName, requirePQ, nil
}

func resolveClientPQTLS(override *tls.Config, serverName string, requirePQ bool) (*tls.Config, error) {
	if override != nil {
		cfg := transport.PurePQTLSConfig(override)
		cfg.VerifyConnection = verifyPurePQConnection
		if serverName != "" && cfg.ServerName == "" {
			cfg.ServerName = serverName
		}
		if err := validateClientCerts(cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}

	caPath, certPath, keyPath, found := resolveBundlePaths()
	if !found {
		if requirePQ || envBool("HANZO_ZAP_REQUIRE_PQ") {
			return nil, fmt.Errorf("zapclient: Pure-PQ mTLS bundle missing: %w", transport.ErrPurePQRequired)
		}
		return nil, nil
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("zapclient: read CA %s: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("zapclient: parse CA %s: no certs", caPath)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("zapclient: load keypair (%s, %s): %w", certPath, keyPath, err)
	}
	if serverName == "" {
		serverName = strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_SERVER_NAME"))
	}
	if serverName == "" {
		serverName = DefaultServerName
	}

	cfg := transport.PurePQTLSConfig(&tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   serverName,
	})
	cfg.VerifyConnection = verifyPurePQConnection
	if err := validateClientCerts(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func verifyPurePQConnection(cs tls.ConnectionState) error {
	return transport.VerifyPurePQTLSState(&cs)
}

func validateClientCerts(cfg *tls.Config) error {
	if len(cfg.Certificates) == 0 {
		return fmt.Errorf("zapclient: Pure-PQ mTLS requires an ML-DSA client certificate: %w", transport.ErrPurePQRequired)
	}
	for _, cert := range cfg.Certificates {
		leaf := cert.Leaf
		if leaf == nil {
			if len(cert.Certificate) == 0 {
				return errors.New("zapclient: empty client certificate chain")
			}
			var err error
			leaf, err = x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return fmt.Errorf("zapclient: parse client certificate: %w", err)
			}
		}
		if !transport.IsPQCert(leaf) {
			return fmt.Errorf("zapclient: classical client certificate %T refused: %w", leaf.PublicKey, transport.ErrPurePQRequired)
		}
	}
	return nil
}

func resolveBundlePaths() (caPath, certPath, keyPath string, ok bool) {
	caPath = strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_CA"))
	certPath = strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_CERT"))
	keyPath = strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_KEY"))
	if dir := strings.TrimSpace(os.Getenv("HANZO_PQ_TLS_DIR")); dir != "" {
		if caPath == "" {
			caPath = filepath.Join(dir, "ca.crt")
		}
		if certPath == "" {
			certPath = filepath.Join(dir, "tls.crt")
		}
		if keyPath == "" {
			keyPath = filepath.Join(dir, "tls.key")
		}
	}
	if caPath != "" || certPath != "" || keyPath != "" {
		return caPath, certPath, keyPath, true
	}
	for _, f := range []string{"ca.crt", "tls.crt", "tls.key"} {
		info, err := os.Stat(filepath.Join(DefaultPQTLSBundleDir, f))
		if err != nil || info.IsDir() {
			return "", "", "", false
		}
	}
	return filepath.Join(DefaultPQTLSBundleDir, "ca.crt"),
		filepath.Join(DefaultPQTLSBundleDir, "tls.crt"),
		filepath.Join(DefaultPQTLSBundleDir, "tls.key"),
		true
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}
