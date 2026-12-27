// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package workload

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

func genPurePQTestBundle(t *testing.T) (dir string, serverTLS *tls.Config) {
	t.Helper()
	dir = t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "IAM Test Pure-PQ CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "hanzo-pq-zap.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost", "hanzo-pq-zap.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for name, data := range map[string][]byte{"ca.crt": caPEM, "tls.crt": certPEM, "tls.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS = transport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	return dir, serverTLS
}

func TestExchangeAndPodOverPurePQZAP(t *testing.T) {
	dir, serverTLS := genPurePQTestBundle(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	srv := &zaphttp.Server{Handler: func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Path()) != "/v1/iam/oauth/token" {
			ctx.SetStatusCode(fasthttp.StatusNotFound)
			return
		}
		vals, _ := url.ParseQuery(string(ctx.PostBody()))
		if vals.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || vals.Get("assertion") != "pod.jwt.assertion" {
			ctx.SetStatusCode(fasthttp.StatusBadRequest)
			return
		}
		out, _ := json.Marshal(map[string]any{"access_token": "pq.zap.token", "expires_in": 3600})
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBody(out)
	}}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	t.Setenv("HANZO_PQ_TLS_DIR", dir)
	t.Setenv("HANZO_ZAP_TLS_CA", "")
	t.Setenv("HANZO_ZAP_TLS_CERT", "")
	t.Setenv("HANZO_ZAP_TLS_KEY", "")

	tok, err := Exchange(context.Background(), "zap+pq://"+ln.Addr().String(), "pod.jwt.assertion\n", nil)
	if err != nil {
		t.Fatalf("Exchange(zap+pq://): %v", err)
	}
	if tok.AccessToken != "pq.zap.token" || time.Until(tok.Expiry) < 59*time.Minute {
		t.Fatalf("unexpected token: %+v", tok)
	}

	// Verify Pod() prefers HANZO_IAM_ZAP_URL over HANZO_IAM_URL.
	saFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(saFile, []byte("pod.jwt.assertion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HANZO_SA_TOKEN", saFile)
	t.Setenv("HANZO_IAM_URL", "http://127.0.0.1:1")
	t.Setenv(EnvZAPURL, "zap+pq://"+ln.Addr().String())

	podTok, err := Pod(context.Background())
	if err != nil {
		t.Fatalf("Pod() over HANZO_IAM_ZAP_URL: %v", err)
	}
	if podTok.AccessToken != "pq.zap.token" {
		t.Fatalf("pod token = %q, want pq.zap.token", podTok.AccessToken)
	}
}

func TestExchangeZAPFailsClosedWithoutBundle(t *testing.T) {
	t.Setenv("HANZO_PQ_TLS_DIR", t.TempDir()) // empty dir -> missing certs
	t.Setenv("HANZO_ZAP_TLS_CA", "")
	t.Setenv("HANZO_ZAP_TLS_CERT", "")
	t.Setenv("HANZO_ZAP_TLS_KEY", "")

	_, err := ExchangeZAP(context.Background(), "127.0.0.1:9653", "assertion", nil)
	if err == nil || !strings.Contains(err.Error(), "IAM workload ZAP exchange") {
		t.Fatalf("expected fail-closed ZAP error, got %v", err)
	}
}
