// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zap-proto.io/go/transport"
)

type testPQTLS struct {
	dir       string
	caFile    string
	certFile  string
	keyFile   string
	serverTLS *tls.Config
	clientTLS *tls.Config
}

func makeTestMLDSAPKI(t *testing.T) testPQTLS {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "iam-kv-zap-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage) ([]byte, []byte, tls.Certificate) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", cn, err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey(%s): %v", cn, err)
		}
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		pair, err := tls.X509KeyPair(cPEM, kPEM)
		if err != nil {
			t.Fatalf("X509KeyPair(%s): %v", cn, err)
		}
		return cPEM, kPEM, pair
	}

	_, _, srvPair := signLeaf(2, "kv-server", x509.ExtKeyUsageServerAuth)
	cliCertPEM, cliKeyPEM, cliPair := signLeaf(3, "iam-client", x509.ExtKeyUsageClientAuth)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, cliCertPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(keyFile, cliKeyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}

	return testPQTLS{
		dir:      dir,
		caFile:   caFile,
		certFile: certFile,
		keyFile:  keyFile,
		serverTLS: transport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{srvPair},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}),
		clientTLS: transport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cliPair},
			RootCAs:      pool,
			ServerName:   "localhost",
		}),
	}
}

func buildMockZAPKVResp(status uint32, body []byte) []byte {
	total := (zapKVHeaderSize + 20 + len(body) + 7) &^ 7
	buf := make([]byte, total)
	copy(buf[0:4], zapKVMagic)
	binary.LittleEndian.PutUint16(buf[4:6], zapKVVersion)
	binary.LittleEndian.PutUint32(buf[8:12], zapKVHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	root := zapKVHeaderSize
	binary.LittleEndian.PutUint32(buf[root+zapKVRespStatus:root+zapKVRespStatus+4], status)
	binary.LittleEndian.PutUint32(buf[root+zapKVRespBody:root+zapKVRespBody+4], uint32(int32(20-zapKVRespBody)))
	binary.LittleEndian.PutUint32(buf[root+zapKVRespBody+4:root+zapKVRespBody+8], uint32(len(body)))
	copy(buf[root+20:], body)
	return buf
}

func parseMockZAPKVReq(frame []byte) (string, []byte) {
	root := int(binary.LittleEndian.Uint32(frame[8:12]))
	readSlice := func(off int) []byte {
		pos := root + off
		rel := int(int32(binary.LittleEndian.Uint32(frame[pos : pos+4])))
		n := int(binary.LittleEndian.Uint32(frame[pos+4 : pos+8]))
		if rel == 0 || n == 0 {
			return nil
		}
		return frame[pos+rel : pos+rel+n]
	}
	return string(readSlice(zapKVFieldPath)), readSlice(zapKVFieldBody)
}

func startMockZAPKVServer(t *testing.T, tlsCfg *tls.Config) string {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := tls.NewListener(rawLn, tlsCfg)
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	store := map[string]string{}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					frame, err := readZAPKVFrame(c)
					if err != nil {
						return
					}
					path, body := parseMockZAPKVReq(frame)
					var status uint32 = 200
					var respBody []byte
					switch path {
					case "/get":
						var req struct{ Key string }
						_ = json.Unmarshal(body, &req)
						mu.Lock()
						v, ok := store[req.Key]
						mu.Unlock()
						if !ok {
							status = 404
							respBody = []byte(`{"error":"not found"}`)
						} else {
							respBody, _ = json.Marshal(map[string]string{"value": v})
						}
					case "/set":
						var req struct{ Key, Value string }
						_ = json.Unmarshal(body, &req)
						mu.Lock()
						store[req.Key] = req.Value
						mu.Unlock()
						respBody = []byte(`{"ok":true}`)
					case "/del":
						var req struct{ Key string }
						_ = json.Unmarshal(body, &req)
						mu.Lock()
						delete(store, req.Key)
						mu.Unlock()
						respBody = []byte(`{"ok":true}`)
					case "/cmd":
						var req struct {
							Cmd  string   `json:"cmd"`
							Args []string `json:"args"`
						}
						_ = json.Unmarshal(body, &req)
						switch strings.ToUpper(req.Cmd) {
						case "PING":
							respBody = []byte(`{"result":"PONG"}`)
						case "SET":
							if len(req.Args) >= 2 {
								mu.Lock()
								store[req.Args[0]] = req.Args[1]
								mu.Unlock()
							}
							respBody = []byte(`{"result":"OK"}`)
						case "DEL":
							mu.Lock()
							for _, k := range req.Args {
								delete(store, k)
							}
							mu.Unlock()
							respBody = []byte(`{"result":1}`)
						default:
							status = 400
							respBody = []byte(`{"error":"unknown cmd"}`)
						}
					default:
						status = 404
					}
					if _, err := c.Write(buildMockZAPKVResp(status, respBody)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return rawLn.Addr().String()
}

func TestOpenKV_PurePQZAPRoundtrip(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	addr := startMockZAPKVServer(t, pki.serverTLS)

	t.Setenv("KV_ZAP_TLS_CERT", pki.certFile)
	t.Setenv("KV_ZAP_TLS_KEY", pki.keyFile)
	t.Setenv("KV_ZAP_TLS_CA", pki.caFile)
	t.Setenv("KV_ZAP_TLS_SERVER_NAME", "localhost")

	ctx := context.Background()
	kvStore, err := OpenKV(ctx, "zap+pq://"+addr)
	if err != nil {
		t.Fatalf("OpenKV(zap+pq://): %v", err)
	}
	defer kvStore.Close()

	if kvStore.zap == nil {
		t.Fatal("expected native Pure-PQ ZAP backend, got nil")
	}
	if st := kvStore.zap.lastState; st == nil || st.CurveID != tls.MLKEM1024 {
		t.Fatalf("expected negotiated MLKEM1024, got %+v", st)
	}

	if _, ok := kvStore.Get(ctx, "missing"); ok {
		t.Fatal("expected cache miss for missing key")
	}
	kvStore.Set(ctx, "app:client-1", []byte(`{"id":"app-1"}`), 30*time.Second)
	got, ok := kvStore.Get(ctx, "app:client-1")
	if !ok || string(got) != `{"id":"app-1"}` {
		t.Fatalf("Get = (%q, %v), want (%q, true)", string(got), ok, `{"id":"app-1"}`)
	}
	kvStore.Del(ctx, "app:client-1")
	if _, ok := kvStore.Get(ctx, "app:client-1"); ok {
		t.Fatal("expected miss after Del")
	}
}

func TestOpenKV_PurePQZAPFailClosed(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{"zap://127.0.0.1:9653", "zap+tls://127.0.0.1:9653"} {
		_, err := OpenKV(ctx, raw)
		if !errors.Is(err, transport.ErrPurePQRequired) {
			t.Fatalf("OpenKV(%q) err = %v, want ErrPurePQRequired", raw, err)
		}
	}

	// Classical ECDSA server must be rejected by Pure-PQ client verification.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "classical-kv"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("create classical cert: %v", err)
	}
	ecCert, _ := x509.ParseCertificate(ecDER)
	ecPool := x509.NewCertPool()
	ecPool.AddCert(ecCert)
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{ecDER}, PrivateKey: ecKey}},
		MinVersion:   tls.VersionTLS13,
	}
	addr := startMockZAPKVServer(t, srvCfg)

	pki := makeTestMLDSAPKI(t)
	cliCfg := pki.clientTLS.Clone()
	cliCfg.RootCAs = ecPool
	if _, err := openZAPKV(ctx, "zap+pq://"+addr, cliCfg); err == nil {
		t.Fatal("expected Pure-PQ ZAP client to reject classical ECDSA server")
	}
}
