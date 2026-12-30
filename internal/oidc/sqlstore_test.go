package oidc

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/orm"
	ormdb "hanzo.ai/orm/db"
	zaplib "lux.network/zap"
)

// sqlstore_test.go runs this package's whole suite against hanzoai/sql when
// SQL_ADDR names a server: openTestDB gives each test its own table, dropped
// afterwards, so a run never meets another's records. All ZAP wire traffic uses
// Pure Native Binary PQ ZAP (0x82 OpRequest / 0x83 OpResponse / 0x84 StreamFrame
// over lux.network/zap, NextProtos nil); legacy zap-http*:// schemes fail closed.

const (
	sqlZAPMsgOpRequest   uint16 = 0x82
	sqlZAPMsgOpResponse  uint16 = 0x83
	sqlZAPMsgStreamFrame uint16 = 0x84

	sqlZAPEdgeFlagStreaming uint32 = 1 << 2
	sqlZAPStreamFlagEnd     uint32 = 1 << 1
	sqlZAPMaxFrameSize      uint32 = 64 << 20

	sqlZAPOpReqOpID     = 16
	sqlZAPOpReqHeaders  = 48
	sqlZAPOpReqPayload  = 56
	sqlZAPOpReqSlotSize = 64

	sqlZAPOpRespStatus    = 0
	sqlZAPOpRespEdgeFlags = 4
	sqlZAPOpRespPayload   = 16

	sqlZAPSFFlags = 8
	sqlZAPSFData  = 24
)

var (
	scratchSeq           atomic.Int64
	errSQLZapHTTPForbid  = errors.New("oidc: legacy ZAP-HTTP/1.0 scheme is forbidden; use Pure Native Binary PQ ZAP (zap+pq://)")
	errSQLPurePQRequired = errors.New("oidc: pure post-quantum TLS 1.3 (ML-KEM-1024 + ML-DSA, NextProtos nil) required")
)

func parseSQLZapAddr(raw string) (network, addr string, forcePQ bool, err error) {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return "", "", false, errors.New("oidc: sql zap addr required")
	}
	low := strings.ToLower(ep)
	switch {
	case strings.HasPrefix(low, "zap-http://"),
		strings.HasPrefix(low, "zap-https://"),
		strings.HasPrefix(low, "zap+http://"),
		strings.HasPrefix(low, "zap+https://"),
		strings.HasPrefix(low, "zaphttp://"),
		strings.HasPrefix(low, "zaphttps://"):
		return "", "", false, fmt.Errorf("%w: %q", errSQLZapHTTPForbid, raw)
	case strings.HasPrefix(low, "zap+native+pq://"):
		ep = ep[len("zap+native+pq://"):]
		forcePQ = true
	case strings.HasPrefix(low, "zap+purepq://"):
		ep = ep[len("zap+purepq://"):]
		forcePQ = true
	case strings.HasPrefix(low, "zap+pq://"):
		ep = ep[len("zap+pq://"):]
		forcePQ = true
	case strings.HasPrefix(low, "zap://"):
		ep = ep[len("zap://"):]
	case strings.HasPrefix(low, "unix://"):
		return "unix", strings.TrimRight(ep[len("unix://"):], "/"), false, nil
	}
	ep = strings.TrimRight(ep, "/")
	if strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, "./") || strings.HasPrefix(ep, "@") {
		return "unix", ep, false, nil
	}
	return "tcp", ep, forcePQ, nil
}

func isLoopbackSQLAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isSQLPQCert(cert *x509.Certificate) bool {
	if cert == nil || cert.PublicKeyAlgorithm != x509.MLDSA {
		return false
	}
	switch cert.SignatureAlgorithm {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	default:
		return false
	}
}

func dialSQLNativeZAP(rawAddr string, timeout time.Duration) (net.Conn, string, error) {
	network, addr, forcePQ, err := parseSQLZapAddr(rawAddr)
	if err != nil {
		return nil, "", err
	}
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.Dial(network, addr)
	if err != nil {
		return nil, "", err
	}
	if network == "unix" {
		return raw, addr, nil
	}

	ca := strings.TrimSpace(os.Getenv("ZAP_TLS_CA"))
	certFile := strings.TrimSpace(os.Getenv("ZAP_TLS_CERT"))
	keyFile := strings.TrimSpace(os.Getenv("ZAP_TLS_KEY"))
	dir := strings.TrimSpace(os.Getenv("ZAP_TLS_DIR"))
	serverName := strings.TrimSpace(os.Getenv("ZAP_TLS_SERVER_NAME"))
	envTLS := ca != "" || certFile != "" || keyFile != "" || dir != ""

	if !envTLS && !forcePQ && isLoopbackSQLAddr(addr) {
		return raw, addr, nil
	}

	if ca == "" && certFile == "" && keyFile == "" {
		if dir == "" {
			if _, serr := os.Stat("/etc/hanzo/pq-tls/ca.crt"); serr == nil {
				dir = "/etc/hanzo/pq-tls"
			}
		}
		if dir != "" {
			ca = filepath.Join(dir, "ca.crt")
			certFile = filepath.Join(dir, "tls.crt")
			keyFile = filepath.Join(dir, "tls.key")
		}
	}
	if serverName == "" {
		if host, _, serr := net.SplitHostPort(addr); serr == nil && host != "" {
			serverName = host
		} else {
			serverName = addr
		}
	}
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		ServerName:       serverName,
		NextProtos:       nil,
	}
	if ca != "" {
		pemBytes, rerr := os.ReadFile(ca)
		if rerr != nil {
			_ = raw.Close()
			return nil, "", rerr
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			_ = raw.Close()
			return nil, "", fmt.Errorf("invalid CA PEM in %s", ca)
		}
		tlsCfg.RootCAs = pool
	}
	if certFile != "" && keyFile != "" {
		cert, lerr := tls.LoadX509KeyPair(certFile, keyFile)
		if lerr != nil {
			_ = raw.Close()
			return nil, "", lerr
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	tc := tls.Client(raw, tlsCfg)
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	st := tc.ConnectionState()
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 || st.NegotiatedProtocol != "" || len(st.PeerCertificates) == 0 {
		_ = tc.Close()
		return nil, "", fmt.Errorf("%w: version=0x%04x curve=%v alpn=%q peers=%d",
			errSQLPurePQRequired, st.Version, st.CurveID, st.NegotiatedProtocol, len(st.PeerCertificates))
	}
	for _, pc := range st.PeerCertificates {
		if !isSQLPQCert(pc) {
			_ = tc.Close()
			return nil, "", fmt.Errorf("%w: peer cert uses %v/%v", errSQLPurePQRequired, pc.PublicKeyAlgorithm, pc.SignatureAlgorithm)
		}
	}
	return tc, addr, nil
}

func encodeSQLNativeHeaders(host string) []byte {
	pairs := [][2]string{
		{"Host", host},
		{"Content-Type", "application/json"},
	}
	dst := make([]byte, 0, 2+len(host)+64)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(pairs)))
	for _, kv := range pairs {
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(kv[0])))
		dst = append(dst, kv[0]...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(kv[1])))
		dst = append(dst, kv[1]...)
	}
	return dst
}

func encodeSQLNativeOpRequest(opID, host string, payload []byte) []byte {
	hdrBytes := encodeSQLNativeHeaders(host)
	b := zaplib.NewBuilder(sqlZAPOpReqSlotSize + len(opID) + len(hdrBytes) + len(payload) + 64)
	ob := b.StartObject(sqlZAPOpReqSlotSize)
	ob.SetText(sqlZAPOpReqOpID, opID)
	ob.SetBytes(sqlZAPOpReqHeaders, hdrBytes)
	if len(payload) > 0 {
		ob.SetBytes(sqlZAPOpReqPayload, payload)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(sqlZAPMsgOpRequest << 8)
}

func writeSQLNativeFrame(w io.Writer, frame []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

func readSQLNativeFrame(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > sqlZAPMaxFrameSize {
		return nil, fmt.Errorf("invalid zap frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func sqlExec(t *testing.T, addr, stmt string) {
	t.Helper()
	conn, host, err := dialSQLNativeZAP(addr, 10*time.Second)
	if err != nil {
		t.Fatalf("exec %q: dial %s: %v", stmt, addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	body, _ := json.Marshal(map[string]any{"sql": stmt})
	reqFrame := encodeSQLNativeOpRequest("POST /exec", host, body)
	if err := writeSQLNativeFrame(conn, reqFrame); err != nil {
		t.Fatalf("exec %q: write frame: %v", stmt, err)
	}

	br := bufio.NewReaderSize(conn, 16<<10)
	respRaw, err := readSQLNativeFrame(br)
	if err != nil {
		t.Fatalf("exec %q: read response: %v", stmt, err)
	}
	msg, err := zaplib.Parse(respRaw)
	if err != nil {
		t.Fatalf("exec %q: parse response: %v", stmt, err)
	}
	if mt := msg.Flags() >> 8; mt != sqlZAPMsgOpResponse {
		t.Fatalf("exec %q: unexpected opcode 0x%02x, want 0x%02x", stmt, mt, sqlZAPMsgOpResponse)
	}
	root := msg.Root()
	status := root.Uint32(sqlZAPOpRespStatus)
	if status == 0 {
		status = http.StatusOK
	}
	edgeFlags := root.Uint32(sqlZAPOpRespEdgeFlags)
	respBody := append([]byte(nil), root.Bytes(sqlZAPOpRespPayload)...)
	if edgeFlags&sqlZAPEdgeFlagStreaming != 0 {
		var buf bytes.Buffer
		buf.Write(respBody)
		for {
			chunkRaw, rerr := readSQLNativeFrame(br)
			if rerr != nil {
				t.Fatalf("exec %q: read stream frame: %v", stmt, rerr)
			}
			smsg, perr := zaplib.Parse(chunkRaw)
			if perr != nil {
				t.Fatalf("exec %q: parse stream frame: %v", stmt, perr)
			}
			if smt := smsg.Flags() >> 8; smt != sqlZAPMsgStreamFrame {
				t.Fatalf("exec %q: unexpected stream opcode 0x%02x", stmt, smt)
			}
			sroot := smsg.Root()
			buf.Write(sroot.Bytes(sqlZAPSFData))
			if sroot.Uint32(sqlZAPSFFlags)&sqlZAPStreamFlagEnd != 0 {
				break
			}
		}
		respBody = buf.Bytes()
	}
	if status != http.StatusOK {
		t.Fatalf("exec %q: status %d %s", stmt, status, respBody)
	}
}

func sqlScratchDB(t *testing.T, addr string) orm.DB {
	t.Helper()
	table := fmt.Sprintf("t%d_%d", time.Now().UnixNano()%1_000_000_000, scratchSeq.Add(1))
	sqlExec(t, addr, fmt.Sprintf(`CREATE TABLE %q (LIKE _entities INCLUDING DEFAULTS INCLUDING CONSTRAINTS)`, table))
	sqlExec(t, addr, fmt.Sprintf(`ALTER TABLE %q ADD PRIMARY KEY (id)`, table))
	db, err := orm.OpenZap(&ormdb.ZapConfig{Addr: addr, Backend: ormdb.ZapSQL, Collection: table})
	if err != nil {
		t.Fatalf("open zap sql: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		sqlExec(t, addr, fmt.Sprintf(`DROP TABLE IF EXISTS %q`, table))
	})
	return db
}

func TestSQLStoreNativeZAPFramingAndFailClosed(t *testing.T) {
	for _, bad := range []string{"zap-http://127.0.0.1:9651", "zap+http://sql:9651", "zaphttp://sql:9651"} {
		if _, _, _, err := parseSQLZapAddr(bad); !errors.Is(err, errSQLZapHTTPForbid) {
			t.Errorf("parseSQLZapAddr(%q) err = %v, want errSQLZapHTTPForbid", bad, err)
		}
	}
	raw := encodeSQLNativeOpRequest("POST /exec", "127.0.0.1:9651", []byte(`{"sql":"SELECT 1"}`))
	msg, err := zaplib.Parse(raw)
	if err != nil {
		t.Fatalf("Parse(OpRequest): %v", err)
	}
	if got := msg.Flags() >> 8; got != sqlZAPMsgOpRequest {
		t.Fatalf("opcode = 0x%02x, want 0x%02x", got, sqlZAPMsgOpRequest)
	}
	if got := msg.Root().Text(sqlZAPOpReqOpID); got != "POST /exec" {
		t.Fatalf("OpID = %q, want POST /exec", got)
	}
}
