package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/store"

	_ "modernc.org/sqlite"
)

type proxyTestEnv struct {
	t         *testing.T
	dbPath    string
	st        *store.Store
	caMgr     *ca.Manager
	srv       *Server
	proxyAddr string
	closeFn   func()
}

func startTrustedProxyTestEnv(t *testing.T, forbiddenCIDRs []string) *proxyTestEnv {
	t.Helper()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "proxy.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	caMgr, err := ca.LoadOrCreate(filepath.Join(tmp, "certs"))
	if err != nil {
		_ = st.Close()
		t.Fatalf("ca.LoadOrCreate: %v", err)
	}
	pipe := audit.NewPipeline(st, dlp.NewEngine([]string{"corp.com"}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	proxySrv := NewServerWithOptions(Options{
		CA:                     caMgr,
		Store:                  st,
		Pipeline:               pipe,
		MaxInspectBytes:        1024 * 1024,
		UpstreamInsecure:       true,
		ListenAddr:             ln.Addr().String(),
		TrustedProxyMode:       true,
		UpstreamForbiddenCIDRs: forbiddenCIDRs,
	})
	srv := &http.Server{Handler: proxySrv}
	go func() { _ = srv.Serve(ln) }()
	return &proxyTestEnv{
		t:         t,
		dbPath:    dbPath,
		st:        st,
		caMgr:     caMgr,
		srv:       proxySrv,
		proxyAddr: ln.Addr().String(),
		closeFn: func() {
			_ = srv.Close()
			_ = ln.Close()
			_ = st.Close()
		},
	}
}

func (e *proxyTestEnv) dialConnectTLS(connectTarget, sniHost string, extraHeaders map[string]string) (*tls.Conn, net.Conn) {
	e.t.Helper()
	conn, err := net.DialTimeout("tcp", e.proxyAddr, 5*time.Second)
	if err != nil {
		e.t.Fatalf("dial proxy: %v", err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", connectTarget, connectTarget)
	for k, v := range extraHeaders {
		req += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		e.t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		_ = conn.Close()
		e.t.Fatalf("expected 200 Connection Established, got %q (%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(e.caMgr.CACertPEM())
	tlsConn := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{
		RootCAs:    pool,
		ServerName: sniHost,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = conn.Close()
		e.t.Fatalf("TLS handshake failed: %v", err)
	}
	return tlsConn, conn
}

func TestTrustedProxyBlocksSSHAndNonTLSWithoutTunnelRaw(t *testing.T) {
	var upstreamHits atomic.Int64
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			_ = c.Close()
		}
	}()

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()

	// 1) SSH-2.0- over CONNECT must be closed immediately (no tunnelRaw) and recorded as BLOCKED.
	c1, err := net.DialTimeout("tcp", env.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(c1, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nX-GitGW-Device: ss-node/10001\r\nX-GitGW-Client-IP: 198.51.100.22\r\n\r\n",
		upLn.Addr().String(), upLn.Addr().String(), base64.StdEncoding.EncodeToString([]byte("zhangsan:")))
	br1 := bufio.NewReader(c1)
	if line, err := br1.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		t.Fatalf("expected 200, got %q (%v)", line, err)
	}
	for {
		l, err := br1.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(c1, "SSH-2.0-OpenSSH_9.0\r\n")
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, readErr := br1.Read(buf)
	_ = c1.Close()
	if readErr == nil {
		t.Fatalf("expected SSH-over-443 connection to be closed by gateway")
	}

	// 2) Arbitrary non-TLS payload over CONNECT must also be closed without tunnelRaw.
	c2, err := net.DialTimeout("tcp", env.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(c2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upLn.Addr().String(), upLn.Addr().String())
	br2 := bufio.NewReader(c2)
	_, _ = br2.ReadString('\n')
	for {
		l, err := br2.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(c2, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, readErr2 := br2.Read(buf)
	_ = c2.Close()
	if readErr2 == nil {
		t.Fatalf("expected non-TLS CONNECT connection to be closed in trusted proxy mode")
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("expected 0 upstream dials for blocked SSH/non-TLS CONNECT, got %d", upstreamHits.Load())
	}

	items, total, err := env.st.ListAudits(model.ProtocolSSHOver443, "", "", 10, 0)
	if err != nil || total != 1 {
		t.Fatalf("expected 1 SSH_OVER_443 audit record, got total=%d err=%v", total, err)
	}
	if items[0].Employee != "zhangsan" || items[0].ClientIP != "198.51.100.22" || items[0].UpstreamStatus != "BLOCKED" {
		t.Fatalf("unexpected SSH_OVER_443 audit attribution: %+v", items[0])
	}
}

func TestTrustedProxyIdentityTargetConsistencyAndPolicyError(t *testing.T) {
	var seenUpstreamDev, seenUpstreamProxyAuth, seenUpstreamClientIP string
	var upstreamPushHits atomic.Int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUpstreamDev = r.Header.Get("X-GitGW-Device")
		seenUpstreamProxyAuth = r.Header.Get("Proxy-Authorization")
		seenUpstreamClientIP = r.Header.Get("X-GitGW-Client-IP")
		if strings.HasSuffix(r.URL.Path, "/git-receive-pack") {
			upstreamPushHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()
	if _, err := env.st.CreateWhitelist(model.WhitelistEntry{
		EntryType: model.WhitelistKnownSaaSHost,
		Value:     upURL.Host,
	}); err != nil {
		t.Fatal(err)
	}

	headers := map[string]string{
		"Proxy-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("zhangsan:")),
		"X-GitGW-Device":      "ss-node-a/10001",
		"X-GitGW-Client-IP":   "192.0.2.55",
	}

	// 1) Normal push with spoofed inner identity headers: outer identity wins, internal headers stripped upstream.
	tlsConn, rawConn := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	innerReq := fmt.Sprintf("POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: %s\r\nX-GitGW-Device: SPOOFED-DEV\r\nProxy-Authorization: Basic %s\r\nContent-Length: 4\r\n\r\n0000",
		upURL.Host, base64.StdEncoding.EncodeToString([]byte("attacker:")))
	_, _ = io.WriteString(tlsConn, innerReq)
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	_ = rawConn.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if seenUpstreamDev != "" || seenUpstreamProxyAuth != "" || seenUpstreamClientIP != "" {
		t.Fatalf("internal headers leaked upstream: dev=%q auth=%q clientIP=%q", seenUpstreamDev, seenUpstreamProxyAuth, seenUpstreamClientIP)
	}

	// Wait for async audit write and require it to succeed before timeout.
	deadline := time.Now().Add(3 * time.Second)
	var recorded bool
	for time.Now().Before(deadline) {
		items, total, listErr := env.st.ListAudits(model.ProtocolHTTPS, "", "", 10, 0)
		if listErr != nil {
			t.Fatalf("ListAudits failed: %v", listErr)
		}
		if total >= 1 {
			if items[0].Employee != "zhangsan" || items[0].DeviceID != "ss-node-a/10001" || items[0].ClientIP != "192.0.2.55" {
				t.Fatalf("inner header spoofed outer identity: %+v", items[0])
			}
			recorded = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !recorded {
		t.Fatalf("timed out waiting for HTTPS audit record with expected employee/device/client_ip")
	}

	// 2) Inner Host mismatch against CONNECT target -> 400 Bad Request, zero upstream hits.
	hitsBefore := upstreamPushHits.Load()
	tlsConn2, rawConn2 := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	_, _ = io.WriteString(tlsConn2, "POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: evil.example:443\r\nContent-Length: 4\r\n\r\n0000")
	resp2, err := http.ReadResponse(bufio.NewReader(tlsConn2), nil)
	if err != nil {
		t.Fatalf("ReadResponse mismatch: %v", err)
	}
	_ = resp2.Body.Close()
	_ = tlsConn2.Close()
	_ = rawConn2.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on host mismatch, got %d", resp2.StatusCode)
	}
	if upstreamPushHits.Load() != hitsBefore {
		t.Fatalf("expected 0 upstream hits on host mismatch")
	}

	// 3) TLS SNI mismatch against CONNECT target -> closed during handshake validation.
	conn3, err := net.DialTimeout("tcp", env.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn3, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host, upURL.Host)
	br3 := bufio.NewReader(conn3)
	_, _ = br3.ReadString('\n')
	for {
		l, err := br3.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	sniConn := tls.Client(&bufferedConn{Conn: conn3, r: br3}, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "other.example.com",
	})
	_ = sniConn.Handshake()
	_, _ = io.WriteString(sniConn, "GET / HTTP/1.1\r\nHost: "+upURL.Host+"\r\n\r\n")
	_ = sniConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, sniReadErr := bufio.NewReader(sniConn).ReadByte()
	_ = sniConn.Close()
	if sniReadErr == nil {
		t.Fatalf("expected connection with mismatched SNI to be closed")
	}

	// 4) Policy store read failure -> 503 Service Unavailable, push NOT forwarded upstream.
	tlsConn4, rawConn4 := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	_ = env.st.Close()
	hitsBeforeErr := upstreamPushHits.Load()
	_, _ = io.WriteString(tlsConn4, fmt.Sprintf("POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\n0000", upURL.Host))
	resp4, err := http.ReadResponse(bufio.NewReader(tlsConn4), nil)
	if err != nil {
		t.Fatalf("ReadResponse policy error: %v", err)
	}
	_ = resp4.Body.Close()
	_ = tlsConn4.Close()
	_ = rawConn4.Close()
	if resp4.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when policy store fails, got %d", resp4.StatusCode)
	}
	if upstreamPushHits.Load() != hitsBeforeErr {
		t.Fatalf("expected 0 upstream push hits when policy store fails")
	}
}

func TestTrustedProxyUpstreamForbiddenCIDRsBlocksLoopback(t *testing.T) {
	var upstreamHits atomic.Int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, config.DefaultUpstreamForbiddenCIDRs)
	defer env.closeFn()

	// Use host "localhost:<port>" or 127.0.0.1:<port> (different port from proxy selfPorts).
	tlsConn, rawConn := env.dialConnectTLS(upURL.Host, upURL.Hostname(), map[string]string{
		"X-GitGW-Client-IP": "not-an-ip",
	})
	_, _ = io.WriteString(tlsConn, fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host))
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	_ = rawConn.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when upstream resolves to forbidden loopback CIDR, got %d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for forbidden loopback target, got %d", upstreamHits.Load())
	}
}

func TestAuditRecordedWhenClientDisconnectsBeforeResponseWrite(t *testing.T) {
	bodyAccepted := make(chan struct{})
	clientClosed := make(chan struct{})
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(bodyAccepted)
		<-clientClosed
		w.WriteHeader(http.StatusOK)
		// Write enough bytes to reliably fail writing to the closed downstream socket.
		_, _ = w.Write([]byte(strings.Repeat("x", 128*1024)))
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()
	if _, err := env.st.CreateWhitelist(model.WhitelistEntry{
		EntryType: model.WhitelistKnownSaaSHost,
		Value:     upURL.Host,
	}); err != nil {
		t.Fatal(err)
	}

	tlsConn, rawConn := env.dialConnectTLS(upURL.Host, upURL.Hostname(), map[string]string{
		"Proxy-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("zhangsan:")),
		"X-GitGW-Device":      "ss-node-a/10001",
		"X-GitGW-Client-IP":   "192.0.2.77",
	})
	_, _ = io.WriteString(tlsConn, fmt.Sprintf("POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\n0000", upURL.Host))

	<-bodyAccepted
	_ = tlsConn.Close()
	_ = rawConn.Close()
	close(clientClosed)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		items, total, err := env.st.ListAudits(model.ProtocolHTTPS, "", "", 10, 0)
		if err != nil {
			t.Fatalf("ListAudits: %v", err)
		}
		if total >= 1 {
			if items[0].Employee != "zhangsan" || items[0].ClientIP != "192.0.2.77" {
				t.Fatalf("unexpected audit identity after disconnect: %+v", items[0])
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected audit record to be saved even when client disconnected before response write")
}

func TestCorruptPolicySettingsBlocksPushButAllowsLFSDownload(t *testing.T) {
	var downloadHits atomic.Int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info/lfs/objects/batch") {
			downloadHits.Add(1)
			w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"transfer":"basic","objects":[]}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()

	// Inject corrupt JSON directly into SQLite settings table.
	rawDB, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`INSERT INTO settings (key, value) VALUES ('self_hosted_guard', '{broken') ON CONFLICT(key) DO UPDATE SET value = excluded.value`); err != nil {
		t.Fatal(err)
	}

	headers := map[string]string{
		"Proxy-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("zhangsan:")),
		"X-GitGW-Device":      "ss-node-a/10001",
		"X-GitGW-Client-IP":   "192.0.2.88",
	}

	// 1) LFS download batch must still succeed (not fail with 503).
	tlsConn, rawConn := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	dlBody := `{"operation":"download","objects":[{"oid":"aaaa","size":123}]}`
	_, _ = io.WriteString(tlsConn, fmt.Sprintf("POST /org/repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: %s\r\nContent-Type: application/vnd.git-lfs+json\r\nContent-Length: %d\r\n\r\n%s",
		upURL.Host, len(dlBody), dlBody))
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse LFS download: %v", err)
	}
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	_ = rawConn.Close()
	if resp.StatusCode != http.StatusOK || downloadHits.Load() != 1 {
		t.Fatalf("expected LFS download to return 200 OK even on corrupt policy, got status=%d hits=%d", resp.StatusCode, downloadHits.Load())
	}

	// 2) LFS upload batch must fail with 503.
	tlsConnUp, rawConnUp := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	upBody := `{"operation":"upload","objects":[{"oid":"bbbb","size":123}]}`
	_, _ = io.WriteString(tlsConnUp, fmt.Sprintf("POST /org/repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: %s\r\nContent-Type: application/vnd.git-lfs+json\r\nContent-Length: %d\r\n\r\n%s",
		upURL.Host, len(upBody), upBody))
	respUp, err := http.ReadResponse(bufio.NewReader(tlsConnUp), nil)
	if err != nil {
		t.Fatalf("ReadResponse LFS upload: %v", err)
	}
	_ = respUp.Body.Close()
	_ = tlsConnUp.Close()
	_ = rawConnUp.Close()
	if respUp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected LFS upload to return 503 on corrupt policy, got %d", respUp.StatusCode)
	}

	// 3) Git push must also fail with 503.
	tlsConnPush, rawConnPush := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	_, _ = io.WriteString(tlsConnPush, fmt.Sprintf("POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\n0000", upURL.Host))
	respPush, err := http.ReadResponse(bufio.NewReader(tlsConnPush), nil)
	if err != nil {
		t.Fatalf("ReadResponse push: %v", err)
	}
	_ = respPush.Body.Close()
	_ = tlsConnPush.Close()
	_ = rawConnPush.Close()
	if respPush.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected git push to return 503 on corrupt policy, got %d", respPush.StatusCode)
	}
}

func TestTrustedProxyPassthroughWithPortMatching(t *testing.T) {
	// Passthrough target using upstream TLS directly (not MITM'd by GitGateway CA).
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "passthrough-ok")
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()

	// Register port-specific passthrough rule on 127.0.0.1:<port>
	if _, err := env.st.CreateWhitelist(model.WhitelistEntry{
		EntryType: model.WhitelistPassthroughHost,
		Value:     upURL.Host,
	}); err != nil {
		t.Fatal(err)
	}

	// Matched host:port should tunnel raw TLS directly (upstream's own cert, not GitGateway CA).
	conn, err := net.DialTimeout("tcp", env.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host, upURL.Host)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("expected 200 CONNECT, got %q (%v)", status, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	tlsConn := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("passthrough TLS handshake failed: %v", err)
	}
	peerIssuer := tlsConn.ConnectionState().PeerCertificates[0].Issuer.CommonName
	if peerIssuer == env.caMgr.CASubject() {
		t.Fatalf("expected passthrough connection NOT to use GitGateway MITM cert")
	}
	_ = tlsConn.Close()
	_ = conn.Close()

	// Different port on the same host must NOT match port-specific passthrough rule.
	if env.srv.shouldPassthrough(upURL.Hostname(), "9999") {
		t.Fatalf("expected port-specific passthrough rule %s NOT to match port 9999", upURL.Host)
	}
}

func TestDialUpstreamTCPFallbackAcrossValidatedCandidates(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	env := startTrustedProxyTestEnv(t, []string{"10.0.0.0/8"})
	defer env.closeFn()

	// First candidate (192.0.2.1) is unreachable/times out within its per-candidate slice;
	// dialUpstreamTCP must fall back to the second validated candidate (127.0.0.1).
	env.srv.lookupIPAddrFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("192.0.2.1")},
			{IP: net.ParseIP("127.0.0.1")},
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	conn, err := env.srv.dialUpstreamTCP(ctx, "tcp", "dualstack.example:"+port)
	if err != nil {
		t.Fatalf("expected dialUpstreamTCP to fall back to second candidate IP, got error: %v", err)
	}
	_ = conn.Close()

	// If ANY candidate is in forbidden CIDR, connection must still be rejected before dialing.
	env.srv.lookupIPAddrFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("127.0.0.1")},
			{IP: net.ParseIP("10.1.2.3")},
		}, nil
	}
	if _, err := env.srv.dialUpstreamTCP(ctx, "tcp", "evil-multi.example:"+port); err == nil {
		t.Fatalf("expected dialUpstreamTCP to reject host when any resolved IP is forbidden")
	}
}

func TestLFSBatchExceedingMaxInspectBytesPreservesFullBody(t *testing.T) {
	var gotBody []byte
	var gotContentLen int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentLen = r.ContentLength
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("upstream ReadAll: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"transfer":"basic","objects":[]}`)
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	env := startTrustedProxyTestEnv(t, nil)
	defer env.closeFn()
	// Shrink inspection cap to 32 bytes to verify bodies exceeding maxInspectBytes are forwarded intact.
	env.srv.maxInspectBytes = 32

	headers := map[string]string{
		"Proxy-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("zhangsan:")),
		"X-GitGW-Device":      "ss-node-a/10001",
		"X-GitGW-Client-IP":   "192.0.2.99",
	}

	dlBody := `{"operation":"download","objects":[{"oid":"0123456789abcdef0123456789abcdef","size":4096}]}`
	if len(dlBody) <= 32 {
		t.Fatalf("test setup error: expected body > 32 bytes")
	}

	tlsConn, rawConn := env.dialConnectTLS(upURL.Host, upURL.Hostname(), headers)
	_, _ = io.WriteString(tlsConn, fmt.Sprintf(
		"POST /org/repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: %s\r\nContent-Type: application/vnd.git-lfs+json\r\nContent-Length: %d\r\n\r\n%s",
		upURL.Host, len(dlBody), dlBody,
	))
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	_ = rawConn.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for oversized LFS batch download, got %d", resp.StatusCode)
	}
	if gotContentLen != int64(len(dlBody)) {
		t.Fatalf("expected upstream Content-Length %d, got %d", len(dlBody), gotContentLen)
	}
	if string(gotBody) != dlBody {
		t.Fatalf("upstream received truncated/corrupted LFS body: got %d bytes (%q), want %d bytes (%q)",
			len(gotBody), string(gotBody), len(dlBody), dlBody)
	}
}
