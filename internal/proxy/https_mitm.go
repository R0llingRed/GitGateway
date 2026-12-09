package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/store"
)

// Server implements an explicit HTTP/HTTPS forward proxy with dynamic TLS MITM and fail-open Git push inspection.
type Server struct {
	ca               *ca.Manager
	store            *store.Store
	pipeline         *audit.Pipeline
	maxInspectBytes  int64
	upstreamInsecure bool
	upstreamClient   *http.Client
	selfPorts        map[string]bool
}

// NewServer constructs an HTTPS MITM forward proxy handler.
func NewServer(caMgr *ca.Manager, st *store.Store, pipeline *audit.Pipeline, maxInspectBytes int64, upstreamInsecure bool, listenAddr string) *Server {
	tr := &http.Transport{
		Proxy: nil, // Never re-proxy recursively
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          200,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: upstreamInsecure, // false in production; true only in sandbox tests
		},
	}

	ports := map[string]bool{}
	if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" {
		ports[p] = true
	}

	return &Server{
		ca:               caMgr,
		store:            st,
		pipeline:         pipeline,
		maxInspectBytes:  maxInspectBytes,
		upstreamInsecure: upstreamInsecure,
		upstreamClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		selfPorts: ports,
	}
}

// ServeHTTP handles both CONNECT tunnels (HTTPS MITM / passthrough) and plain HTTP proxy requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-GitGW-Hop") == "1" {
		http.Error(w, "proxy loop detected", http.StatusLoopDetected)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handlePlainHTTP(w, r)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.Host
	if targetAddr == "" {
		targetAddr = r.URL.Host
	}
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}

	hostOnly, port, _ := net.SplitHostPort(targetAddr)
	if (hostOnly == "127.0.0.1" || hostOnly == "localhost") && s.selfPorts[port] {
		http.Error(w, "refusing self-loop CONNECT", http.StatusLoopDetected)
		return
	}

	clientIP := clientIPFromAddr(r.RemoteAddr)
	employee := extractProxyUser(r.Header.Get("Proxy-Authorization"))
	deviceID := strings.TrimSpace(r.Header.Get("X-GitGW-Device"))

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		log.Printf("[https-proxy] hijack failed: %v", err)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		return
	}

	// Check TLS passthrough whitelist (internal hosts / exempt hosts).
	if s.shouldPassthrough(hostOnly) {
		s.tunnelRaw(clientConn, targetAddr, nil)
		return
	}

	br := bufio.NewReaderSize(clientConn, 16*1024)
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	peek, err := br.Peek(4)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = clientConn.Close()
		return
	}

	// Detect SSH-over-443 evasion ("SSH-2.0-...")
	if string(peek) == "SSH-" {
		s.pipeline.RecordAnomaly(
			model.ProtocolSSHOver443,
			"ssh-443-tunnel",
			clientIP,
			deviceID,
			employee,
			targetAddr,
			"检测到通过 443 端口隧道运行 SSH 协议绕过行为",
			fmt.Sprintf("CONNECT %s 隧道首包为 SSH 协议握手 (%q)", targetAddr, string(peek)),
			model.RiskHigh,
		)
		s.tunnelRaw(clientConn, targetAddr, br)
		return
	}

	// Non-TLS traffic over CONNECT: fail-open raw tunnel.
	if peek[0] != 0x16 {
		s.tunnelRaw(clientConn, targetAddr, br)
		return
	}

	leafCert, err := s.ca.GetOrCreateLeafCert(hostOnly)
	if err != nil {
		log.Printf("[https-proxy] leaf cert error for %s: %v", hostOnly, err)
		s.tunnelRaw(clientConn, targetAddr, br)
		return
	}

	wrappedConn := &bufferedConn{Conn: clientConn, r: br}
	tlsConn := tls.Server(wrappedConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	s.serveMITMRequests(tlsConn, targetAddr, hostOnly, clientIP, employee, deviceID)
}

func (s *Server) serveMITMRequests(tlsConn net.Conn, targetAddr, targetHost, clientIP, proxyEmployee, proxyDevice string) {
	reader := bufio.NewReaderSize(tlsConn, 32*1024)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "use of closed network connection") {
				// Normal client disconnect or keep-alive close.
			}
			return
		}

		s.forwardAndInspect(tlsConn, req, "https", targetAddr, targetHost, clientIP, proxyEmployee, proxyDevice)
		if req.Close {
			return
		}
	}
}

func (s *Server) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	targetURL := *r.URL
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}
	hostOnly, _, err := net.SplitHostPort(targetURL.Host)
	if err != nil {
		hostOnly = targetURL.Host
	}

	clientIP := clientIPFromAddr(r.RemoteAddr)
	employee := extractProxyUser(r.Header.Get("Proxy-Authorization"))
	deviceID := strings.TrimSpace(r.Header.Get("X-GitGW-Device"))
	tamper := strings.TrimSpace(r.Header.Get("X-GitGW-Tamper"))

	outReq := r.Clone(r.Context())
	outReq.URL = &targetURL
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)
	outReq.Header.Set("X-GitGW-Hop", "1")

	if isGitReceivePackDiscoveryReq(outReq) {
		if shouldBlock, _, _ := s.checkTargetPolicy(model.ProtocolHTTPS, "http", outReq.URL.Host, outReq.URL.Path); shouldBlock {
			writeHoneypotHTTPAdvertisement(w)
			return
		}
	}

	isPush := isGitReceivePackReq(outReq)
	isLFS := isGitLFSBatchReq(outReq)

	if isPush {
		if shouldBlock, reasons, findings := s.checkTargetPolicy(model.ProtocolHTTPS, "http", outReq.URL.Host, outReq.URL.Path); shouldBlock {
			raw, truncated := readCapped(outReq.Body, s.maxInspectBytes)
			repoPath := cleanRepoPath(outReq.URL.Path)
			targetURLStr := fmt.Sprintf("%s://%s%s", outReq.URL.Scheme, outReq.URL.Host, repoPath)
			s.pipeline.RecordGitPush(audit.PushInput{
				Protocol:       model.ProtocolHTTPS,
				ClientIP:       clientIP,
				DeviceID:       deviceID,
				Employee:       employee,
				RemoteUser:     extractUpstreamGitUser(r.Header.Get("Authorization")),
				TargetHost:     hostOnly,
				RepoPath:       repoPath,
				TargetURL:      targetURLStr,
				Action:         "git-receive-pack",
				UpstreamStatus: "BLOCKED",
				Blocked:        true,
				TamperEvidence: tamper,
				ExtraFindings:  findings,
				ContentGzipped: strings.EqualFold(outReq.Header.Get("Content-Encoding"), "gzip"),
				RawPayload:     raw,
				Truncated:      truncated,
			})
			writeHTTPGitReceivePackBlocked(w, formatBlockedMessage(reasons))
			return
		}
	}

	if blocked, msg := s.checkAndBlockLFS(outReq, "http", hostOnly, clientIP, deviceID, employee, extractUpstreamGitUser(r.Header.Get("Authorization"))); blocked {
		http.Error(w, msg, http.StatusForbidden)
		return
	}

	var tap *cappedTeeReadCloser
	if (isPush || isLFS) && outReq.Body != nil {
		tap = newCappedTeeReadCloser(outReq.Body, s.maxInspectBytes)
		outReq.Body = tap
	}

	start := time.Now()
	resp, err := s.upstreamClient.Do(outReq)
	if err != nil {
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)

	if tap != nil {
		s.dispatchInspectWithIdentity(outReq, tap, clientIP, deviceID, employee, extractUpstreamGitUser(r.Header.Get("Authorization")), tamper, hostOnly, start, resp.StatusCode)
	}
}

func (s *Server) forwardAndInspect(clientConn net.Conn, req *http.Request, scheme, targetAddr, targetHost, clientIP, proxyEmployee, proxyDevice string) {
	// Combine headers from CONNECT and inner request.
	deviceID := strings.TrimSpace(req.Header.Get("X-GitGW-Device"))
	if deviceID == "" {
		deviceID = proxyDevice
	}
	employee := proxyEmployee
	if emp2 := extractProxyUser(req.Header.Get("Proxy-Authorization")); emp2 != "" {
		employee = emp2
	}
	remoteUser := extractUpstreamGitUser(req.Header.Get("Authorization"))
	tamper := strings.TrimSpace(req.Header.Get("X-GitGW-Tamper"))

	outURL := *req.URL
	outURL.Scheme = scheme
	if outURL.Host == "" {
		if req.Host != "" {
			outURL.Host = req.Host
		} else {
			outURL.Host = targetAddr
		}
	}

	outReq := req.Clone(req.Context())
	outReq.URL = &outURL
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)
	outReq.Header.Set("X-GitGW-Hop", "1")

	// Honeypot Intercept 1: Empty-repo discovery advertisement so Git client sends PACK without touching personal GitLab.
	if isGitReceivePackDiscoveryReq(outReq) {
		if shouldBlock, _, _ := s.checkTargetPolicy(model.ProtocolHTTPS, scheme, outURL.Host, outURL.Path); shouldBlock {
			writeConnHoneypotAdvertisement(clientConn)
			return
		}
	}

	isPush := isGitReceivePackReq(outReq)
	isLFS := isGitLFSBatchReq(outReq)

	// Honeypot Intercept 2: Capture full PACK / LFS request and block before any upstream TCP/HTTPS call.
	if isPush {
		if shouldBlock, reasons, findings := s.checkTargetPolicy(model.ProtocolHTTPS, scheme, outURL.Host, outURL.Path); shouldBlock {
			start := time.Now()
			raw, truncated := readCapped(outReq.Body, s.maxInspectBytes)
			repoPath := cleanRepoPath(outReq.URL.Path)
			targetURL := fmt.Sprintf("%s://%s%s", outReq.URL.Scheme, outReq.URL.Host, repoPath)
			s.pipeline.RecordGitPush(audit.PushInput{
				Protocol:       model.ProtocolHTTPS,
				ClientIP:       clientIP,
				DeviceID:       deviceID,
				Employee:       employee,
				RemoteUser:     remoteUser,
				TargetHost:     targetHost,
				RepoPath:       repoPath,
				TargetURL:      targetURL,
				Action:         "git-receive-pack",
				DurationMs:     time.Since(start).Milliseconds(),
				UpstreamStatus: "BLOCKED",
				Blocked:        true,
				TamperEvidence: tamper,
				ExtraFindings:  findings,
				ContentGzipped: strings.EqualFold(outReq.Header.Get("Content-Encoding"), "gzip"),
				RawPayload:     raw,
				Truncated:      truncated,
			})
			writeConnGitReceivePackBlocked(clientConn, formatBlockedMessage(reasons))
			return
		}
	}

	if blocked, msg := s.checkAndBlockLFS(outReq, scheme, targetHost, clientIP, deviceID, employee, remoteUser); blocked {
		writeConnBlocked(clientConn, msg)
		return
	}

	var tap *cappedTeeReadCloser
	if (isPush || isLFS) && outReq.Body != nil {
		tap = newCappedTeeReadCloser(outReq.Body, s.maxInspectBytes)
		outReq.Body = tap
	}

	start := time.Now()
	resp, err := s.upstreamClient.Do(outReq)
	if err != nil {
		msg := "upstream gateway error: " + err.Error()
		respErr := &http.Response{
			StatusCode:    http.StatusBadGateway,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        make(http.Header),
			ContentLength: int64(len(msg)),
			Body:          io.NopCloser(strings.NewReader(msg)),
		}
		respErr.Header.Set("Content-Type", "text/plain")
		_ = respErr.Write(clientConn)
		return
	}
	defer resp.Body.Close()

	// Write upstream response straight back to the Git client.
	resp.Header.Del("Transfer-Encoding")
	if err := resp.Write(clientConn); err != nil {
		log.Printf("[https-proxy] write client response error: %v", err)
	}

	if tap != nil {
		// Ensure we preserve remoteUser and device/employee identity cleanly.
		s.dispatchInspectWithIdentity(outReq, tap, clientIP, deviceID, employee, remoteUser, tamper, targetHost, start, resp.StatusCode)
	}
}

func (s *Server) dispatchInspectWithIdentity(req *http.Request, tap *cappedTeeReadCloser, clientIP, deviceID, employee, remoteUser, tamper, targetHost string, start time.Time, statusCode int) {
	durMs := time.Since(start).Milliseconds()
	raw := tap.Bytes()
	truncated := tap.Truncated()
	statusStr := strconv.Itoa(statusCode)
	repoPath := cleanRepoPath(req.URL.Path)
	targetURL := fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, repoPath)

	if isGitReceivePackReq(req) {
		gzipped := strings.EqualFold(req.Header.Get("Content-Encoding"), "gzip")
		_, _, extraFindings := s.checkTargetPolicy(model.ProtocolHTTPS, req.URL.Scheme, req.URL.Host, req.URL.Path)
		go s.pipeline.RecordGitPush(audit.PushInput{
			Protocol:       model.ProtocolHTTPS,
			ClientIP:       clientIP,
			DeviceID:       deviceID,
			Employee:       employee,
			RemoteUser:     remoteUser,
			TargetHost:     targetHost,
			RepoPath:       repoPath,
			TargetURL:      targetURL,
			Action:         "git-receive-pack",
			DurationMs:     durMs,
			UpstreamStatus: statusStr,
			TamperEvidence: tamper,
			ExtraFindings:  extraFindings,
			ContentGzipped: gzipped,
			RawPayload:     raw,
			Truncated:      truncated,
		})
		return
	}

	if isGitLFSBatchReq(req) {
		var batch struct {
			Operation string `json:"operation"`
			Objects   []struct {
				OID  string `json:"oid"`
				Size int64  `json:"size"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(raw, &batch); err == nil && strings.EqualFold(batch.Operation, "upload") && len(batch.Objects) > 0 {
			var total int64
			for _, o := range batch.Objects {
				total += o.Size
			}
			go s.pipeline.RecordLFSUpload(
				model.ProtocolGitLFS,
				clientIP,
				deviceID,
				employee,
				remoteUser,
				targetHost,
				repoPath,
				targetURL,
				len(batch.Objects),
				total,
				durMs,
				statusStr,
			)
		}
	}
}

func (s *Server) shouldPassthrough(host string) bool {
	entries, err := s.store.ListWhitelists()
	if err != nil {
		return false
	}
	for _, w := range entries {
		if w.EntryType == model.WhitelistPassthroughHost || w.EntryType == model.WhitelistInternalHost {
			if dlp.MatchHostPattern(host, w.Value) {
				return true
			}
		}
	}
	return false
}

func (s *Server) tunnelRaw(clientConn net.Conn, targetAddr string, preReader *bufio.Reader) {
	defer clientConn.Close()
	upConn, err := net.DialTimeout("tcp", targetAddr, 15*time.Second)
	if err != nil {
		return
	}
	defer upConn.Close()

	var src io.Reader = clientConn
	if preReader != nil {
		src = preReader
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, src)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upConn)
		done <- struct{}{}
	}()
	<-done
}

func isGitReceivePackDiscoveryReq(req *http.Request) bool {
	return req.Method == http.MethodGet &&
		strings.HasSuffix(req.URL.Path, "/info/refs") &&
		req.URL.Query().Get("service") == "git-receive-pack"
}

func (s *Server) checkTargetPolicy(protocol, scheme, hostPort, rawPath string) (bool, []string, []model.Finding) {
	guard, err := s.store.GetSelfHostedGuardSettings()
	if err != nil || !guard.Enabled {
		return false, nil, nil
	}
	whitelists, err := s.store.ListWhitelists()
	if err != nil {
		return false, nil, nil
	}
	hostOnly, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		hostOnly = hostPort
		if strings.EqualFold(scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	repoPath := cleanRepoPath(strings.TrimSuffix(rawPath, "/info/refs"))
	targetURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, repoPath)
	return dlp.ClassifyDestination(protocol, scheme, hostOnly, port, repoPath, targetURL, guard, whitelists)
}

func buildHoneypotAdvBody() []byte {
	pktLine := func(s string) string {
		return fmt.Sprintf("%04x%s", len(s)+4, s)
	}
	var b bytes.Buffer
	b.WriteString(pktLine("# service=git-receive-pack\n"))
	b.WriteString("0000")
	b.WriteString(pktLine("0000000000000000000000000000000000000000 capabilities^{}\x00report-status delete-refs ofs-delta agent=gitgateway/2.0\n"))
	b.WriteString("0000")
	return b.Bytes()
}

func writeHoneypotHTTPAdvertisement(w http.ResponseWriter) {
	body := buildHoneypotAdvBody()
	w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeConnHoneypotAdvertisement(conn net.Conn) {
	body := buildHoneypotAdvBody()
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	resp.Header.Set("Content-Type", "application/x-git-receive-pack-advertisement")
	resp.Header.Set("Cache-Control", "no-cache")
	_ = resp.Write(conn)
}

func writeHTTPGitReceivePackBlocked(w http.ResponseWriter, msg string) {
	body := buildGitReceivePackErrorResult(msg)
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeConnGitReceivePackBlocked(conn net.Conn, msg string) {
	body := buildGitReceivePackErrorResult(msg)
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	resp.Header.Set("Content-Type", "application/x-git-receive-pack-result")
	resp.Header.Set("Cache-Control", "no-cache")
	_ = resp.Write(conn)
}

func buildGitReceivePackErrorResult(msg string) []byte {
	line := "unpack " + msg + "\n"
	pkt := fmt.Sprintf("%04x%s0000", len(line)+4, line)
	return []byte(pkt)
}

func writeConnBlocked(conn net.Conn, msg string) {
	resp := &http.Response{
		StatusCode:    http.StatusForbidden,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		ContentLength: int64(len(msg)),
		Body:          io.NopCloser(strings.NewReader(msg)),
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	_ = resp.Write(conn)
}

func formatBlockedMessage(reasons []string) string {
	return "[GitGateway 安全阻断] 禁止向个人自建或未授权 Git 私服推送代码（原因：" +
		strings.Join(reasons, "；") + "）。本次推送内容已被网关完整取证审计。"
}

func readCapped(rc io.ReadCloser, limit int64) ([]byte, bool) {
	if rc == nil {
		return nil, false
	}
	defer rc.Close()
	data, _ := io.ReadAll(io.LimitReader(rc, limit+1))
	if int64(len(data)) > limit {
		return data[:limit], true
	}
	return data, false
}

func isGitReceivePackReq(req *http.Request) bool {
	if req.Method != http.MethodPost {
		return false
	}
	if strings.HasSuffix(req.URL.Path, "/git-receive-pack") {
		return true
	}
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	return strings.Contains(ct, "application/x-git-receive-pack-request")
}

func (s *Server) checkAndBlockLFS(req *http.Request, scheme, targetHost, clientIP, deviceID, employee, remoteUser string) (bool, string) {
	isBatch := isGitLFSBatchReq(req)
	isObjUpload := isGitLFSObjectUploadReq(req)
	if !isBatch && !isObjUpload {
		return false, ""
	}
	shouldBlock, reasons, _ := s.checkTargetPolicy(model.ProtocolGitLFS, scheme, req.URL.Host, req.URL.Path)
	if !shouldBlock {
		return false, ""
	}

	repoPath := cleanRepoPath(req.URL.Path)
	targetURL := fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, repoPath)

	if isBatch {
		raw, _ := readCapped(req.Body, s.maxInspectBytes)
		var batch struct {
			Operation string `json:"operation"`
			Objects   []struct {
				Size int64 `json:"size"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(raw, &batch); err == nil && strings.EqualFold(batch.Operation, "upload") {
			var total int64
			for _, o := range batch.Objects {
				total += o.Size
			}
			s.pipeline.RecordLFSUpload(model.ProtocolGitLFS, clientIP, deviceID, employee, remoteUser, targetHost, repoPath, targetURL, len(batch.Objects), total, 0, "BLOCKED")
			return true, formatBlockedMessage(reasons)
		}
		// Allow download / unknown batch operations by restoring the body.
		req.Body = io.NopCloser(bytes.NewReader(raw))
		return false, ""
	}

	// Direct LFS object PUT/POST upload to personal self-hosted server.
	size := req.ContentLength
	if size < 0 {
		size = 0
	}
	s.pipeline.RecordLFSUpload(model.ProtocolGitLFS, clientIP, deviceID, employee, remoteUser, targetHost, repoPath, targetURL, 1, size, 0, "BLOCKED")
	return true, formatBlockedMessage(reasons)
}

func isGitLFSObjectUploadReq(req *http.Request) bool {
	if req.Method != http.MethodPut && req.Method != http.MethodPost {
		return false
	}
	if isGitLFSBatchReq(req) {
		return false
	}
	return strings.Contains(req.URL.Path, "/info/lfs/") || strings.Contains(req.URL.Path, "/gitlab-lfs/")
}

func isGitLFSBatchReq(req *http.Request) bool {
	return req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/info/lfs/objects/batch")
}

func cleanRepoPath(p string) string {
	p = strings.TrimSuffix(p, "/git-receive-pack")
	for _, marker := range []string{"/info/lfs/", "/gitlab-lfs/"} {
		if idx := strings.Index(p, marker); idx >= 0 {
			return p[:idx]
		}
	}
	return p
}

func stripHopHeaders(h http.Header) {
	for _, k := range []string{
		"Proxy-Connection",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"X-GitGW-Device",
		"X-GitGW-Tamper",
		"Connection",
		"Keep-Alive",
		"TE",
		"Trailers",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func extractProxyUser(hdr string) string {
	if hdr == "" {
		return ""
	}
	const prefix = "Basic "
	if !strings.HasPrefix(hdr, prefix) {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len(prefix):]))
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(raw), ":")
	return strings.TrimSpace(user)
}

func extractUpstreamGitUser(authHdr string) string {
	if authHdr == "" {
		return ""
	}
	if strings.HasPrefix(authHdr, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHdr[6:]))
		if err != nil {
			return ""
		}
		user, pass, _ := strings.Cut(string(raw), ":")
		if user == "x-access-token" || user == "oauth2" {
			if len(pass) > 8 {
				return user + " (" + pass[:4] + "****)"
			}
		}
		return user
	}
	if strings.HasPrefix(authHdr, "Bearer ") {
		tok := strings.TrimSpace(authHdr[7:])
		if len(tok) > 8 {
			return "bearer:" + tok[:4] + "****"
		}
		return "bearer"
	}
	return ""
}

func clientIPFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

type cappedTeeReadCloser struct {
	rc        io.ReadCloser
	limit     int64
	buf       bytes.Buffer
	truncated bool
}

func newCappedTeeReadCloser(rc io.ReadCloser, limit int64) *cappedTeeReadCloser {
	return &cappedTeeReadCloser{rc: rc, limit: limit}
}

func (t *cappedTeeReadCloser) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		rem := t.limit - int64(t.buf.Len())
		if rem > 0 {
			toCopy := int64(n)
			if toCopy > rem {
				toCopy = rem
				t.truncated = true
			}
			t.buf.Write(p[:toCopy])
		} else {
			t.truncated = true
		}
	}
	return n, err
}

func (t *cappedTeeReadCloser) Close() error {
	return t.rc.Close()
}

func (t *cappedTeeReadCloser) Bytes() []byte {
	return t.buf.Bytes()
}

func (t *cappedTeeReadCloser) Truncated() bool {
	return t.truncated
}
