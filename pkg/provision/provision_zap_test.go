// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package provision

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
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

func genProvisionPurePQBundle(t *testing.T) (dir string, serverTLS *tls.Config) {
	t.Helper()
	dir = t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Provision Test Pure-PQ CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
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

func TestReconcilerPurePQZAPPreferredOverHTTP(t *testing.T) {
	dir, serverTLS := genProvisionPurePQBundle(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}

	var hits atomic.Int32
	srv := &zaphttp.Server{Handler: func(ctx *fasthttp.RequestCtx) {
		hits.Add(1)
		if string(ctx.Request.Header.Peek("Authorization")) != "Bearer svc-token" {
			ctx.SetStatusCode(fasthttp.StatusUnauthorized)
			return
		}
		switch string(ctx.Path()) {
		case "/v1/iam/admin/applications/upsert":
			out, _ := json.Marshal(map[string]string{"status": "ok", "action": "created"})
			ctx.SetStatusCode(fasthttp.StatusOK)
			ctx.SetBody(out)
		default:
			ctx.SetStatusCode(fasthttp.StatusNotFound)
		}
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

	// BaseURL is unreachable; ZAPEndpoint must take precedence over Pure-PQ ZAP.
	r := &Reconciler{
		BaseURL:     "http://127.0.0.1:1",
		ZAPEndpoint: "zap+pq://" + ln.Addr().String(),
		Token:       "svc-token",
	}
	defer r.Close()

	results := r.Apply(context.Background(), []Client{
		{Organization: "hanzo", Name: "hanzo-app", ClientId: "hanzo-app", GrantTypes: []string{"client_credentials"}},
	})
	if len(results) != 1 || results[0].Err != nil || results[0].Action != "created" {
		t.Fatalf("Apply over zap+pq:// failed: %+v", results)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}
