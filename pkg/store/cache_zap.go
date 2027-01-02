// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zap-proto.io/go/transport"
)

// Wire constants matching hanzoai/kv/modules/zap/zap_protocol.h.
const (
	zapKVMagic       = "ZAP\x00"
	zapKVMagicU32    = uint32('Z') | uint32('A')<<8 | uint32('P')<<16
	zapKVVersion     = uint16(1)
	zapKVHeaderSize  = 16
	zapKVRootFixed   = 20 // [0..3] reserved, [4..11] path ptr, [12..19] body ptr
	zapKVMsgType     = uint16(301)
	zapKVFieldPath   = 4
	zapKVFieldBody   = 12
	zapKVRespStatus  = 0
	zapKVRespBody    = 4
	zapKVDefaultPort = "9999"
	zapKVMaxFrame    = 16 << 20
)

var zapKVReqBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 256)
		return &b
	},
}

var errZAPKVNotFound = errors.New("store: kv zap: not found")

func isZAPKVScheme(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "zap+pq://") ||
		strings.HasPrefix(s, "zap+purepq://") ||
		strings.HasPrefix(s, "zap+unix://") ||
		strings.HasPrefix(s, "zap+tls://") ||
		strings.HasPrefix(s, "zap://")
}

// zapKVClient speaks Hanzo KV's native binary ZAP protocol unconditionally over
// Pure-PQ mTLS 1.3 (:9999 default) for TCP endpoints, or over a local Unix
// domain socket (zap:///path/to.sock).
type zapKVClient struct {
	network string
	addr    string
	tlsCfg  *tls.Config
	timeout time.Duration
	maxIdle int

	mu        sync.Mutex
	idle      []net.Conn
	lastState *tls.ConnectionState
	closed    atomic.Bool
}

// parseZAPKVEndpoint validates rawURL and returns the transport network
// ("tcp" or "unix"), dial address, optional TLS server_name, and optional
// tls_dir query override.
//
// Canonical zap://<host>.zt (and legacy aliases zap+pq://, zap+purepq://)
// resolve to TCP on default port 9999 with mandatory Pure-PQ mTLS 1.3.
// Local Unix sockets use zap:///path/to.sock (or zap+unix:///path/to.sock).
// Non-PQ zap+tls:// and Kubernetes *.svc.cluster.local hosts are refused.
func parseZAPKVEndpoint(rawURL string) (network, addr, serverName, tlsDir string, err error) {
	s := strings.TrimSpace(rawURL)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "zap+tls://"):
		return "", "", "", "", fmt.Errorf("store: kv zap non-pure-PQ endpoint %q refused: %w", s, transport.ErrPurePQRequired)
	case strings.HasPrefix(lower, "zap+unix://"):
		sock := strings.TrimSpace(s[len("zap+unix://"):])
		if i := strings.IndexByte(sock, '?'); i >= 0 {
			sock = sock[:i]
		}
		if !strings.HasPrefix(sock, "/") || len(sock) <= 1 {
			return "", "", "", "", fmt.Errorf("store: kv zap invalid unix socket path in %q", rawURL)
		}
		return "unix", sock, "", "", nil
	case !strings.HasPrefix(lower, "zap://") &&
		!strings.HasPrefix(lower, "zap+pq://") &&
		!strings.HasPrefix(lower, "zap+purepq://"):
		return "", "", "", "", fmt.Errorf("store: kv zap unsupported scheme in %q", rawURL)
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", "", fmt.Errorf("store: kv zap parse url: %w", err)
	}

	// Local UDS: zap:///run/hanzo/kv.sock (empty host, absolute socket path).
	if strings.EqualFold(u.Scheme, "zap") && u.Host == "" && strings.HasPrefix(u.Path, "/") {
		if len(u.Path) <= 1 {
			return "", "", "", "", fmt.Errorf("store: kv zap invalid unix socket path in %q", rawURL)
		}
		return "unix", u.Path, "", "", nil
	}

	host := u.Hostname()
	if host == "" {
		return "", "", "", "", fmt.Errorf("store: kv zap missing host in %q", rawURL)
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasSuffix(lowerHost, ".svc.cluster.local") || lowerHost == "svc.cluster.local" {
		return "", "", "", "", fmt.Errorf("store: kv zap cluster-local host %q refused (use zap://<host>.zt or local UDS)", host)
	}
	port := u.Port()
	if port == "" {
		port = zapKVDefaultPort
	}
	addr = net.JoinHostPort(host, port)
	serverName = strings.TrimSpace(u.Query().Get("server_name"))
	tlsDir = strings.TrimSpace(u.Query().Get("tls_dir"))
	return "tcp", addr, serverName, tlsDir, nil
}

func openZAPKV(ctx context.Context, rawURL string, tlsOverride *tls.Config) (*zapKVClient, error) {
	network, addr, serverName, tlsDir, err := parseZAPKVEndpoint(rawURL)
	if err != nil {
		return nil, err
	}

	var tlsCfg *tls.Config
	if network == "tcp" {
		tlsCfg, err = buildPurePQKVClientTLS(addr, serverName, tlsDir, tlsOverride)
		if err != nil {
			return nil, err
		}
	}

	c := &zapKVClient{
		network: network,
		addr:    addr,
		tlsCfg:  tlsCfg,
		timeout: 200 * time.Millisecond,
		maxIdle: max(4, transport.DefaultLanes()*2),
	}
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := c.Ping(pingCtx); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("store: ping KV ZAP %s: %w", addr, err)
	}
	return c, nil
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func buildPurePQKVClientTLS(addr, serverName, tlsDir string, base *tls.Config) (*tls.Config, error) {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}

	certFile := firstNonEmptyEnv("KV_ZAP_TLS_CERT", "ZAP_TLS_CERT")
	keyFile := firstNonEmptyEnv("KV_ZAP_TLS_KEY", "ZAP_TLS_KEY")
	caFile := firstNonEmptyEnv("KV_ZAP_TLS_CA", "ZAP_TLS_CA")
	dir := strings.TrimSpace(os.Getenv("PQ_TLS_DIR"))
	if dir == "" {
		dir = strings.TrimSpace(tlsDir)
	}
	if dir != "" {
		if certFile == "" {
			certFile = filepath.Join(dir, "tls.crt")
		}
		if keyFile == "" {
			keyFile = filepath.Join(dir, "tls.key")
		}
		if caFile == "" {
			caFile = filepath.Join(dir, "ca.crt")
		}
	}

	if cfg.RootCAs == nil && caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("store: kv zap read CA %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("store: kv zap no valid certs in CA %s", caFile)
		}
		cfg.RootCAs = pool
	}

	if len(cfg.Certificates) == 0 && (certFile != "" || keyFile != "") {
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("%w: store: kv zap requires both cert and key files", transport.ErrPurePQRequired)
		}
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("store: kv zap load client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}

	if len(cfg.Certificates) == 0 || cfg.RootCAs == nil {
		return nil, fmt.Errorf("%w: store: kv zap requires Pure-PQ mTLS cert, key, and CA (set KV_ZAP_TLS_{CERT,KEY,CA}, ZAP_TLS_{CERT,KEY,CA}, or PQ_TLS_DIR)",
			transport.ErrPurePQRequired)
	}

	for i := range cfg.Certificates {
		for j, der := range cfg.Certificates[i].Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil || !transport.IsPQCert(parsed) {
				return nil, fmt.Errorf("%w: store: kv zap client cert[%d][%d] must be FIPS 204 ML-DSA", transport.ErrPurePQRequired, i, j)
			}
		}
	}

	if cfg.ServerName == "" {
		if serverName != "" {
			cfg.ServerName = serverName
		} else if envSN := firstNonEmptyEnv("KV_ZAP_TLS_SERVER_NAME", "ZAP_TLS_SERVER_NAME"); envSN != "" {
			cfg.ServerName = envSN
		} else if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			cfg.ServerName = host
		}
	}
	cfg.SessionTicketsDisabled = true
	return transport.PurePQTLSConfig(cfg), nil
}

func (c *zapKVClient) Close() error {
	if c == nil || !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.mu.Lock()
	conns := c.idle
	c.idle = nil
	c.mu.Unlock()
	var firstErr error
	for _, conn := range conns {
		if err := conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *zapKVClient) dial(ctx context.Context) (net.Conn, error) {
	if c.closed.Load() {
		return nil, transport.ErrClosed
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	if c.network == "unix" {
		raw, err := dialer.DialContext(ctx, "unix", c.addr)
		if err != nil {
			return nil, fmt.Errorf("kv zap dial unix %s: %w", c.addr, err)
		}
		return raw, nil
	}
	if c.tlsCfg == nil {
		return nil, fmt.Errorf("kv zap tcp requires Pure-PQ TLS: %w", transport.ErrPurePQRequired)
	}
	raw, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("kv zap dial %s: %w", c.addr, err)
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	tc := tls.Client(raw, c.tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("kv zap pure-pq handshake %s: %w", c.addr, err)
	}
	st := tc.ConnectionState()
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("kv zap pure-pq verify %s: %w", c.addr, err)
	}
	c.mu.Lock()
	c.lastState = &st
	c.mu.Unlock()
	return tc, nil
}

func (c *zapKVClient) getConn(ctx context.Context) (net.Conn, bool, error) {
	if c.closed.Load() {
		return nil, false, transport.ErrClosed
	}
	c.mu.Lock()
	if n := len(c.idle); n > 0 {
		conn := c.idle[n-1]
		c.idle = c.idle[:n-1]
		c.mu.Unlock()
		return conn, true, nil
	}
	c.mu.Unlock()
	conn, err := c.dial(ctx)
	return conn, false, err
}

func (c *zapKVClient) putConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if c.closed.Load() {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	if len(c.idle) < c.maxIdle {
		c.idle = append(c.idle, conn)
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	_ = conn.Close()
}

func encodeZAPKVRequest(path string, body []byte) []byte {
	return encodeZAPKVRequestInto(nil, path, body)
}

func encodeZAPKVRequestInto(dst []byte, path string, body []byte) []byte {
	const rootOff = zapKVHeaderSize
	pathOff := rootOff + zapKVRootFixed
	bodyOff := pathOff + len(path)
	total := (bodyOff + len(body) + 7) &^ 7

	var buf []byte
	if cap(dst) >= total {
		buf = dst[:total]
		clear(buf[:pathOff])
		clear(buf[bodyOff+len(body) : total])
	} else {
		buf = make([]byte, total)
	}
	binary.LittleEndian.PutUint32(buf[0:4], zapKVMagicU32)
	binary.LittleEndian.PutUint16(buf[4:6], zapKVVersion)
	binary.LittleEndian.PutUint16(buf[6:8], zapKVMsgType)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(rootOff))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))

	if len(path) > 0 {
		pos := rootOff + zapKVFieldPath
		binary.LittleEndian.PutUint32(buf[pos:pos+4], uint32(int32(pathOff-pos)))
		binary.LittleEndian.PutUint32(buf[pos+4:pos+8], uint32(len(path)))
		copy(buf[pathOff:], path)
	}
	if len(body) > 0 {
		pos := rootOff + zapKVFieldBody
		binary.LittleEndian.PutUint32(buf[pos:pos+4], uint32(int32(bodyOff-pos)))
		binary.LittleEndian.PutUint32(buf[pos+4:pos+8], uint32(len(body)))
		copy(buf[bodyOff:], body)
	}
	return buf
}

func decodeZAPKVResponse(frame []byte) (uint32, []byte, error) {
	if len(frame) < zapKVHeaderSize {
		return 0, nil, errors.New("kv zap: truncated header")
	}
	if binary.LittleEndian.Uint32(frame[0:4]) != zapKVMagicU32 {
		return 0, nil, fmt.Errorf("kv zap: invalid magic %q", frame[0:4])
	}
	if ver := binary.LittleEndian.Uint16(frame[4:6]); ver != zapKVVersion {
		return 0, nil, fmt.Errorf("kv zap: unsupported version %d", ver)
	}
	rootOff := binary.LittleEndian.Uint32(frame[8:12])
	total := binary.LittleEndian.Uint32(frame[12:16])
	if int(total) > len(frame) || rootOff+12 > total {
		return 0, nil, fmt.Errorf("kv zap: malformed frame (root=%d size=%d len=%d)", rootOff, total, len(frame))
	}
	status := binary.LittleEndian.Uint32(frame[rootOff+zapKVRespStatus : rootOff+zapKVRespStatus+4])
	pos := rootOff + zapKVRespBody
	rel := int32(binary.LittleEndian.Uint32(frame[pos : pos+4]))
	blen := binary.LittleEndian.Uint32(frame[pos+4 : pos+8])
	if rel == 0 || blen == 0 {
		return status, nil, nil
	}
	abs := int64(pos) + int64(rel)
	if abs < 0 || abs+int64(blen) > int64(total) {
		return 0, nil, fmt.Errorf("kv zap: body slice out of bounds")
	}
	return status, frame[abs : abs+int64(blen)], nil
}

func readZAPKVFrame(r io.Reader) ([]byte, error) {
	var hdr [zapKVHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != zapKVMagicU32 {
		return nil, fmt.Errorf("kv zap: invalid response magic %q", hdr[0:4])
	}
	if ver := binary.LittleEndian.Uint16(hdr[4:6]); ver != zapKVVersion {
		return nil, fmt.Errorf("kv zap: unsupported response version %d", ver)
	}
	total := binary.LittleEndian.Uint32(hdr[12:16])
	if total < zapKVHeaderSize || total > zapKVMaxFrame {
		return nil, fmt.Errorf("kv zap: invalid response size %d", total)
	}
	frame := make([]byte, total)
	copy(frame[:zapKVHeaderSize], hdr[:])
	if total > zapKVHeaderSize {
		if _, err := io.ReadFull(r, frame[zapKVHeaderSize:]); err != nil {
			return nil, err
		}
	}
	return frame, nil
}

func (c *zapKVClient) roundTrip(ctx context.Context, path string, reqBody []byte) (uint32, []byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	bp := zapKVReqBufPool.Get().(*[]byte)
	frame := encodeZAPKVRequestInto(*bp, path, reqBody)
	defer func() {
		if cap(frame) <= 64<<10 {
			*bp = frame[:0]
		}
		zapKVReqBufPool.Put(bp)
	}()
	for attempt := 0; attempt < 2; attempt++ {
		conn, reused, err := c.getConn(ctx)
		if err != nil {
			return 0, nil, err
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(c.timeout)
		}
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write(frame); err != nil {
			_ = conn.Close()
			if reused && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return 0, nil, fmt.Errorf("kv zap write %s: %w", path, err)
		}
		respFrame, err := readZAPKVFrame(conn)
		if err != nil {
			_ = conn.Close()
			if reused && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return 0, nil, fmt.Errorf("kv zap read %s: %w", path, err)
		}
		status, body, decErr := decodeZAPKVResponse(respFrame)
		if decErr != nil {
			_ = conn.Close()
			return 0, nil, decErr
		}
		c.putConn(conn)
		return status, body, nil
	}
	return 0, nil, errors.New("kv zap: exhausted retries")
}

func (c *zapKVClient) Do(ctx context.Context, cmd string, args ...string) error {
	payload, err := json.Marshal(struct {
		Cmd  string   `json:"cmd"`
		Args []string `json:"args,omitempty"`
	}{Cmd: cmd, Args: args})
	if err != nil {
		return err
	}
	status, body, err := c.roundTrip(ctx, "/cmd", payload)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("kv zap %s: status %d: %s", cmd, status, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *zapKVClient) Ping(ctx context.Context) error {
	return c.Do(ctx, "PING")
}

func (c *zapKVClient) Get(ctx context.Context, key string) ([]byte, error) {
	payload, err := json.Marshal(struct {
		Key string `json:"key"`
	}{Key: key})
	if err != nil {
		return nil, err
	}
	status, body, err := c.roundTrip(ctx, "/get", payload)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, errZAPKVNotFound
	}
	if status != 200 {
		return nil, fmt.Errorf("kv zap get: status %d", status)
	}
	var env struct {
		Value string `json:"value"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err == nil {
		if env.Error != "" {
			return nil, errors.New(env.Error)
		}
		return []byte(env.Value), nil
	}
	const prefix = `{"value":"`
	const suffix = `"}`
	if len(body) >= len(prefix)+len(suffix) &&
		string(body[:len(prefix)]) == prefix &&
		string(body[len(body)-len(suffix):]) == suffix {
		out := make([]byte, len(body)-len(prefix)-len(suffix))
		copy(out, body[len(prefix):len(body)-len(suffix)])
		return out, nil
	}
	return nil, fmt.Errorf("kv zap get: invalid response")
}

func (c *zapKVClient) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	if ttl > 0 {
		ms := max(ttl.Milliseconds(), 1)
		return c.Do(ctx, "SET", key, string(val), "PX", strconv.FormatInt(ms, 10))
	}
	payload, err := json.Marshal(struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}{Key: key, Value: string(val)})
	if err != nil {
		return err
	}
	status, body, err := c.roundTrip(ctx, "/set", payload)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("kv zap set: status %d: %s", status, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *zapKVClient) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		payload, err := json.Marshal(struct {
			Key string `json:"key"`
		}{Key: keys[0]})
		if err != nil {
			return err
		}
		status, _, err := c.roundTrip(ctx, "/del", payload)
		if err != nil {
			return err
		}
		if status != 200 && status != 404 {
			return fmt.Errorf("kv zap del: status %d", status)
		}
		return nil
	}
	return c.Do(ctx, "DEL", keys...)
}
