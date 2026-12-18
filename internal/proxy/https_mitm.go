package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/store"
)

// Options configures the HTTPS MITM forward proxy server.
type Options struct {
	CA                     *ca.Manager
	Store                  *store.Store
	Pipeline               *audit.Pipeline
	MaxInspectBytes        int64
	UpstreamInsecure       bool
	ListenAddr             string
	TrustedProxyMode       bool
	UpstreamForbiddenCIDRs []string
	DialContext            func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Server implements an explicit HTTP/HTTPS forward proxy with dynamic TLS MITM and fail-open Git push inspection.
type Server struct {
	ca                *ca.Manager
	store             *store.Store
	pipeline          *audit.Pipeline
	maxInspectBytes   int64
	upstreamInsecure  bool
	trustedProxyMode  bool
	forbiddenPrefixes []netip.Prefix
	forbiddenCIDRErr  error
	lookupIPAddrFn    func(context.Context, string) ([]net.IPAddr, error)
	customDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	upstreamClient    *http.Client
	selfPorts         map[string]bool
}

// NewServer constructs an HTTPS MITM forward proxy handler with default options.
func NewServer(caMgr *ca.Manager, st *store.Store, pipeline *audit.Pipeline, maxInspectBytes int64, upstreamInsecure bool, listenAddr string) *Server {
	return NewServerWithOptions(Options{
		CA:               caMgr,
		Store:            st,
		Pipeline:         pipeline,
		MaxInspectBytes:  maxInspectBytes,
		UpstreamInsecure: upstreamInsecure,
		ListenAddr:       listenAddr,
	})
}

// NewServerWithOptions constructs an HTTPS MITM forward proxy handler with explicit linkage options.
func NewServerWithOptions(opts Options) *Server {
	forbiddenPrefixes, cidrErr := parseForbiddenCIDRs(opts.UpstreamForbiddenCIDRs)

	ports := map[string]bool{}
	if _, p, err := net.SplitHostPort(opts.ListenAddr); err == nil && p != "" {
		ports[p] = true
	}

	s := &Server{
		ca:                opts.CA,
		store:             opts.Store,
		pipeline:          opts.Pipeline,
		maxInspectBytes:   opts.MaxInspectBytes,
		upstreamInsecure:  opts.UpstreamInsecure,
		trustedProxyMode:  opts.TrustedProxyMode,
		forbiddenPrefixes: forbiddenPrefixes,
		forbiddenCIDRErr:  cidrErr,
		lookupIPAddrFn:    net.DefaultResolver.LookupIPAddr,
		customDialContext: opts.DialContext,
		selfPorts:         ports,
	}

	tr := &http.Transport{
		Proxy:                 nil, // Never re-proxy recursively
		DialContext:           s.dialUpstreamTCP,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          200,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.UpstreamInsecure, // false in production; true only in sandbox tests
		},
	}

	s.upstreamClient = &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return s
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
	rawTarget := r.Host
	if rawTarget == "" {
		rawTarget = r.URL.Host
	}
	connectHost, connectPort, err := parseCanonicalHostPort(rawTarget, "443")
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	targetAddr := net.JoinHostPort(connectHost, connectPort)

	if (connectHost == "127.0.0.1" || connectHost == "::1" || connectHost == "localhost") && s.selfPorts[connectPort] {
		http.Error(w, "refusing self-loop CONNECT", http.StatusLoopDetected)
		return
	}

	peerIP := clientIPFromAddr(r.RemoteAddr)
	clientIP := peerIP
	employee := sanitizeHeaderVal(extractProxyUser(r.Header.Get("Proxy-Authorization")))
	deviceID := sanitizeHeaderVal(r.Header.Get("X-GitGW-Device"))

	if s.trustedProxyMode {
		rawClientIP := strings.TrimSpace(r.Header.Get("X-GitGW-Client-IP"))
		if rawClientIP != "" {
			if addr, err := netip.ParseAddr(rawClientIP); err == nil {
				clientIP = addr.Unmap().String()
			} else {
				log.Printf("[https-proxy] invalid X-GitGW-Client-IP %q from peer %s; falling back to peer IP", rawClientIP, peerIP)
			}
		} else {
			log.Printf("[https-proxy] missing X-GitGW-Client-IP from trusted peer %s; falling back to peer IP", peerIP)
		}
	}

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
	if s.shouldPassthrough(connectHost, connectPort) {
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
		if s.trustedProxyMode {
			s.pipeline.RecordAnomalyWithStatus(
				model.ProtocolSSHOver443,
				"ssh-443-blocked",
				clientIP,
				deviceID,
				employee,
				targetAddr,
				"阻断通过 443 端口隧道运行的 SSH 协议绕过行为",
				fmt.Sprintf("CONNECT %s 隧道首包为 SSH 协议握手 (%q)，已关闭连接", targetAddr, string(peek)),
				model.RiskCritical,
				true,
				"BLOCKED",
			)
			_ = clientConn.Close()
			return
		}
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

	// Non-TLS traffic over CONNECT: close in trusted proxy mode, fail-open raw tunnel otherwise.
	if peek[0] != 0x16 {
		if s.trustedProxyMode {
			log.Printf("[https-proxy] non-TLS payload over CONNECT rejected in trusted proxy mode: target=%s client=%s employee=%s first4=%q", targetAddr, clientIP, employee, string(peek))
			_ = clientConn.Close()
			return
		}
		s.tunnelRaw(clientConn, targetAddr, br)
		return
	}

	leafCert, err := s.ca.GetOrCreateLeafCert(connectHost)
	if err != nil {
		log.Printf("[https-proxy] leaf cert error for %s: %v", connectHost, err)
		if s.trustedProxyMode {
			_ = clientConn.Close()
			return
		}
		s.tunnelRaw(clientConn, targetAddr, br)
		return
	}

	wrappedConn := &bufferedConn{Conn: clientConn, r: br}
	tlsConn := tls.Server(wrappedConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		if s.trustedProxyMode {
			log.Printf("[https-proxy] client TLS handshake failed for %s (client=%s employee=%s): %v", targetAddr, clientIP, employee, err)
		}
		_ = tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	if s.trustedProxyMode {
		sni := normalizeHost(tlsConn.ConnectionState().ServerName)
		if sni != "" && sni != connectHost {
			log.Printf("[https-proxy] TLS SNI mismatch rejected: connect=%s sni=%s client=%s employee=%s", connectHost, sni, clientIP, employee)
			return
		}
	}

	s.serveMITMRequests(tlsConn, targetAddr, connectHost, connectPort, clientIP, employee, deviceID)
}

func (s *Server) serveMITMRequests(tlsConn net.Conn, targetAddr, connectHost, connectPort, clientIP, proxyEmployee, proxyDevice string) {
	reader := bufio.NewReaderSize(tlsConn, 32*1024)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "use of closed network connection") {
				// Normal client disconnect or keep-alive close.
			}
			return
		}

		shouldClose := s.forwardAndInspect(tlsConn, req, "https", targetAddr, connectHost, connectPort, clientIP, proxyEmployee, proxyDevice)
		if req.Close || shouldClose {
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
		shouldBlock, _, _, policyErr := s.checkTargetPolicy(model.ProtocolHTTPS, "http", outReq.URL.Host, outReq.URL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check error on discovery %s: %v", outReq.URL.String(), policyErr)
			http.Error(w, "GitGateway policy store unavailable", http.StatusServiceUnavailable)
			return
		}
		if shouldBlock {
			writeHoneypotHTTPAdvertisement(w)
			return
		}
	}

	isPush := isGitReceivePackReq(outReq)
	isLFS := isGitLFSBatchReq(outReq)

	if isPush {
		shouldBlock, reasons, findings, policyErr := s.checkTargetPolicy(model.ProtocolHTTPS, "http", outReq.URL.Host, outReq.URL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check error on push %s: %v", outReq.URL.String(), policyErr)
			http.Error(w, "GitGateway policy store unavailable", http.StatusServiceUnavailable)
			return
		}
		if shouldBlock {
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

	if blocked, statusCode, msg := s.checkAndBlockLFS(outReq, "http", hostOnly, clientIP, deviceID, employee, extractUpstreamGitUser(r.Header.Get("Authorization"))); blocked {
		http.Error(w, msg, statusCode)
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

	if tap != nil {
		s.dispatchInspectWithIdentity(outReq, tap, clientIP, deviceID, employee, extractUpstreamGitUser(r.Header.Get("Authorization")), tamper, hostOnly, start, resp.StatusCode)
	}

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) forwardAndInspect(clientConn net.Conn, req *http.Request, scheme, targetAddr, connectHost, connectPort, clientIP, proxyEmployee, proxyDevice string) bool {
	deviceID := proxyDevice
	employee := proxyEmployee
	if !s.trustedProxyMode {
		if dev2 := sanitizeHeaderVal(req.Header.Get("X-GitGW-Device")); dev2 != "" {
			deviceID = dev2
		}
		if emp2 := sanitizeHeaderVal(extractProxyUser(req.Header.Get("Proxy-Authorization"))); emp2 != "" {
			employee = emp2
		}
	}
	remoteUser := extractUpstreamGitUser(req.Header.Get("Authorization"))
	tamper := sanitizeHeaderVal(req.Header.Get("X-GitGW-Tamper"))

	outURL := *req.URL
	outURL.Scheme = scheme
	outHost := req.Host
	if s.trustedProxyMode {
		if err := validateInnerTargetConsistency(req, connectHost, connectPort); err != nil {
			log.Printf("[https-proxy] target consistency mismatch rejected: connect=%s:%s reqHost=%q url=%q client=%s employee=%s err=%v",
				connectHost, connectPort, req.Host, req.URL.String(), clientIP, employee, err)
			writeConnError(clientConn, http.StatusBadRequest, "CONNECT target and HTTP request host mismatch")
			return true
		}
		canonical := canonicalHostPort(scheme, connectHost, connectPort)
		outURL.Host = canonical
		outHost = canonical
	} else if outURL.Host == "" {
		if req.Host != "" {
			outURL.Host = req.Host
		} else {
			outURL.Host = targetAddr
		}
	}

	outReq := req.Clone(req.Context())
	outReq.URL = &outURL
	outReq.RequestURI = ""
	if s.trustedProxyMode {
		outReq.Host = outHost
	}
	stripHopHeaders(outReq.Header)
	outReq.Header.Set("X-GitGW-Hop", "1")

	// Honeypot Intercept 1: Empty-repo discovery advertisement so Git client sends PACK without touching personal GitLab.
	if isGitReceivePackDiscoveryReq(outReq) {
		shouldBlock, _, _, policyErr := s.checkTargetPolicy(model.ProtocolHTTPS, scheme, outURL.Host, outURL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check error on discovery %s: %v", outURL.String(), policyErr)
			writeConnError(clientConn, http.StatusServiceUnavailable, "GitGateway policy store unavailable")
			return true
		}
		if shouldBlock {
			writeConnHoneypotAdvertisement(clientConn)
			return false
		}
	}

	isPush := isGitReceivePackReq(outReq)
	isLFS := isGitLFSBatchReq(outReq)

	// Honeypot Intercept 2: Capture full PACK / LFS request and block before any upstream TCP/HTTPS call.
	if isPush {
		shouldBlock, reasons, findings, policyErr := s.checkTargetPolicy(model.ProtocolHTTPS, scheme, outURL.Host, outURL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check error on push %s: %v", outURL.String(), policyErr)
			writeConnError(clientConn, http.StatusServiceUnavailable, "GitGateway policy store unavailable")
			return true
		}
		if shouldBlock {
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
				TargetHost:     connectHost,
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
			return false
		}
	}

	if blocked, statusCode, msg := s.checkAndBlockLFS(outReq, scheme, connectHost, clientIP, deviceID, employee, remoteUser); blocked {
		writeConnError(clientConn, statusCode, msg)
		return statusCode == http.StatusServiceUnavailable || statusCode == http.StatusBadRequest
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
		return true
	}
	defer resp.Body.Close()

	if tap != nil {
		// Dispatch audit before writing response back so a client disconnect cannot drop the audit record.
		s.dispatchInspectWithIdentity(outReq, tap, clientIP, deviceID, employee, remoteUser, tamper, connectHost, start, resp.StatusCode)
	}

	// Write upstream response straight back to the Git client.
	resp.Header.Del("Transfer-Encoding")
	if err := resp.Write(clientConn); err != nil {
		log.Printf("[https-proxy] write client response error: %v", err)
		return true
	}
	return resp.Close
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
		_, _, extraFindings, policyErr := s.checkTargetPolicy(model.ProtocolHTTPS, req.URL.Scheme, req.URL.Host, req.URL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check warning during async audit of %s: %v", targetURL, policyErr)
		}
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

func (s *Server) shouldPassthrough(host, port string) bool {
	entries, err := s.store.ListWhitelists()
	if err != nil {
		return false
	}
	for _, w := range entries {
		if w.EntryType == model.WhitelistPassthroughHost || w.EntryType == model.WhitelistInternalHost {
			if dlp.MatchHostOrHostPort(host, port, w.Value) {
				return true
			}
		}
	}
	return false
}

func (s *Server) tunnelRaw(clientConn net.Conn, targetAddr string, preReader *bufio.Reader) {
	defer clientConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upConn, err := s.dialUpstreamTCP(ctx, "tcp", targetAddr)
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

func (s *Server) checkTargetPolicy(protocol, scheme, hostPort, rawPath string) (bool, []string, []model.Finding, error) {
	guard, err := s.store.GetSelfHostedGuardSettings()
	if err != nil {
		return false, nil, nil, err
	}
	if !guard.Enabled {
		return false, nil, nil, nil
	}
	whitelists, err := s.store.ListWhitelists()
	if err != nil {
		return false, nil, nil, err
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
	shouldBlock, reasons, findings := dlp.ClassifyDestination(protocol, scheme, hostOnly, port, repoPath, targetURL, guard, whitelists)
	return shouldBlock, reasons, findings, nil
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

func writeConnError(conn net.Conn, statusCode int, msg string) {
	resp := &http.Response{
		StatusCode:    statusCode,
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

func (s *Server) checkAndBlockLFS(req *http.Request, scheme, targetHost, clientIP, deviceID, employee, remoteUser string) (bool, int, string) {
	isBatch := isGitLFSBatchReq(req)
	isObjUpload := isGitLFSObjectUploadReq(req)
	if !isBatch && !isObjUpload {
		return false, 0, ""
	}

	repoPath := cleanRepoPath(req.URL.Path)
	targetURL := fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, repoPath)

	if isBatch {
		origBody := req.Body
		var raw []byte
		var readErr error
		if origBody != nil {
			raw, readErr = io.ReadAll(io.LimitReader(origBody, s.maxInspectBytes+1))
		}
		if readErr != nil {
			if origBody != nil {
				_ = origBody.Close()
			}
			log.Printf("[https-proxy] read LFS batch body error for %s: %v", req.URL.String(), readErr)
			return true, http.StatusBadRequest, "failed to read Git LFS batch request"
		}
		if int64(len(raw)) > s.maxInspectBytes {
			// Exceeded inspection cap: preserve full stream by stitching the already-read prefix back onto origBody.
			log.Printf("[https-proxy] LFS batch body exceeded %d bytes for %s; forwarding full stream without truncation", s.maxInspectBytes, req.URL.String())
			if origBody != nil {
				req.Body = &multiReadCloser{
					Reader: io.MultiReader(bytes.NewReader(raw), origBody),
					Closer: origBody,
				}
			} else {
				req.Body = io.NopCloser(bytes.NewReader(raw))
			}
			return false, 0, ""
		}
		if origBody != nil {
			_ = origBody.Close()
		}

		var batch struct {
			Operation string `json:"operation"`
			Objects   []struct {
				Size int64 `json:"size"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(raw, &batch); err != nil || !strings.EqualFold(batch.Operation, "upload") {
			// Restore full body and allow non-upload batch operations (e.g. download) without policy store blocking.
			req.Body = io.NopCloser(bytes.NewReader(raw))
			return false, 0, ""
		}

		shouldBlock, reasons, _, policyErr := s.checkTargetPolicy(model.ProtocolGitLFS, scheme, req.URL.Host, req.URL.Path)
		if policyErr != nil {
			log.Printf("[https-proxy] policy check error on LFS upload %s: %v", req.URL.String(), policyErr)
			return true, http.StatusServiceUnavailable, "GitGateway policy store unavailable"
		}
		if !shouldBlock {
			req.Body = io.NopCloser(bytes.NewReader(raw))
			return false, 0, ""
		}

		var total int64
		for _, o := range batch.Objects {
			total += o.Size
		}
		s.pipeline.RecordLFSUpload(model.ProtocolGitLFS, clientIP, deviceID, employee, remoteUser, targetHost, repoPath, targetURL, len(batch.Objects), total, 0, "BLOCKED")
		return true, http.StatusForbidden, formatBlockedMessage(reasons)
	}

	shouldBlock, reasons, _, policyErr := s.checkTargetPolicy(model.ProtocolGitLFS, scheme, req.URL.Host, req.URL.Path)
	if policyErr != nil {
		log.Printf("[https-proxy] policy check error on LFS object upload %s: %v", req.URL.String(), policyErr)
		return true, http.StatusServiceUnavailable, "GitGateway policy store unavailable"
	}
	if !shouldBlock {
		return false, 0, ""
	}

	// Direct LFS object PUT/POST upload to personal self-hosted server.
	size := req.ContentLength
	if size < 0 {
		size = 0
	}
	s.pipeline.RecordLFSUpload(model.ProtocolGitLFS, clientIP, deviceID, employee, remoteUser, targetHost, repoPath, targetURL, 1, size, 0, "BLOCKED")
	return true, http.StatusForbidden, formatBlockedMessage(reasons)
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
		"X-GitGW-Client-IP",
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
	mu        sync.Mutex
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
		t.mu.Lock()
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
		t.mu.Unlock()
	}
	return n, err
}

func (t *cappedTeeReadCloser) Close() error {
	return t.rc.Close()
}

func (t *cappedTeeReadCloser) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf.Bytes()...)
}

func (t *cappedTeeReadCloser) Truncated() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.truncated
}

type multiReadCloser struct {
	io.Reader
	Closer io.Closer
}

func (m *multiReadCloser) Close() error {
	if m.Closer != nil {
		return m.Closer.Close()
	}
	return nil
}

func (s *Server) dialUpstreamTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	if s.customDialContext != nil {
		return s.customDialContext(ctx, network, addr)
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !s.trustedProxyMode || (len(s.forbiddenPrefixes) == 0 && s.forbiddenCIDRErr == nil) {
		return dialer.DialContext(ctx, network, addr)
	}
	if s.forbiddenCIDRErr != nil {
		return nil, s.forbiddenCIDRErr
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream address %q: %w", addr, err)
	}
	trimmedHost := strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(trimmedHost); err == nil {
		unmapped := ip.Unmap()
		if isForbiddenAddr(unmapped, s.forbiddenPrefixes) {
			return nil, fmt.Errorf("blocked upstream address %s: forbidden CIDR", unmapped.String())
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(unmapped.String(), port))
	}

	lookupFn := s.lookupIPAddrFn
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupIPAddr
	}
	resolved, err := lookupFn(ctx, trimmedHost)
	if err != nil {
		return nil, fmt.Errorf("resolve upstream %s: %w", trimmedHost, err)
	}
	candidates := make([]netip.Addr, 0, len(resolved))
	for _, r := range resolved {
		a, ok := netip.AddrFromSlice(r.IP)
		if !ok {
			continue
		}
		u := a.Unmap()
		if isForbiddenAddr(u, s.forbiddenPrefixes) {
			return nil, fmt.Errorf("blocked upstream %s resolved to forbidden address %s", trimmedHost, u.String())
		}
		candidates = append(candidates, u)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no valid IP resolved for upstream %s", trimmedHost)
	}
	var lastErr error
	for idx, candidate := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var cancelAttempt context.CancelFunc
		if remaining := len(candidates) - idx; remaining > 1 {
			perAttempt := 5 * time.Second
			if dl, ok := ctx.Deadline(); ok {
				if slice := time.Until(dl) / time.Duration(remaining); slice > 0 && slice < perAttempt {
					perAttempt = slice
				}
			}
			attemptCtx, cancelAttempt = context.WithTimeout(ctx, perAttempt)
		}
		conn, dialErr := dialer.DialContext(attemptCtx, network, net.JoinHostPort(candidate.String(), port))
		if cancelAttempt != nil {
			cancelAttempt()
		}
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func parseForbiddenCIDRs(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if addr, err2 := netip.ParseAddr(s); err2 == nil {
				u := addr.Unmap()
				bits := 32
				if u.Is6() {
					bits = 128
				}
				out = append(out, netip.PrefixFrom(u, bits))
				continue
			}
			return nil, fmt.Errorf("invalid upstream forbidden CIDR %q: %w", raw, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func isForbiddenAddr(addr netip.Addr, prefixes []netip.Prefix) bool {
	u := addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func parseCanonicalHostPort(rawHostPort, defaultPort string) (string, string, error) {
	raw := strings.TrimSpace(rawHostPort)
	if raw == "" || strings.ContainsAny(raw, "\r\n\t @/?#\\") {
		return "", "", fmt.Errorf("invalid host:port %q", rawHostPort)
	}

	var host, port string
	switch {
	case strings.HasPrefix(raw, "["):
		if strings.Contains(raw, "]:") {
			h, p, err := net.SplitHostPort(raw)
			if err != nil {
				return "", "", err
			}
			host, port = h, p
		} else if strings.HasSuffix(raw, "]") {
			host, port = raw, defaultPort
		} else {
			return "", "", fmt.Errorf("malformed bracketed host %q", rawHostPort)
		}
	case strings.Count(raw, ":") == 1:
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", "", err
		}
		host, port = h, p
	case strings.Count(raw, ":") > 1:
		if _, err := netip.ParseAddr(raw); err != nil {
			return "", "", fmt.Errorf("malformed IPv6 host %q", rawHostPort)
		}
		host, port = raw, defaultPort
	default:
		host, port = raw, defaultPort
	}

	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	port = strconv.Itoa(pn)

	host = normalizeHost(host)
	if host == "" {
		return "", "", fmt.Errorf("empty host in %q", rawHostPort)
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] == 0x7f {
			return "", "", fmt.Errorf("control character in host %q", rawHostPort)
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	return host, port, nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func canonicalHostPort(scheme, host, port string) string {
	defaultPort := "443"
	if strings.EqualFold(scheme, "http") {
		defaultPort = "80"
	}
	if port == defaultPort {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func validateInnerTargetConsistency(req *http.Request, connectHost, connectPort string) error {
	if req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("unexpected scheme %q inside HTTPS CONNECT", req.URL.Scheme)
	}
	if req.Host == "" && req.URL.Host == "" {
		return fmt.Errorf("missing Host and URL host")
	}
	if req.Host != "" {
		h, p, err := parseCanonicalHostPort(req.Host, "443")
		if err != nil {
			return err
		}
		if h != connectHost || p != connectPort {
			return fmt.Errorf("Host %s:%s != CONNECT %s:%s", h, p, connectHost, connectPort)
		}
	}
	if req.URL.Host != "" {
		h, p, err := parseCanonicalHostPort(req.URL.Host, "443")
		if err != nil {
			return err
		}
		if h != connectHost || p != connectPort {
			return fmt.Errorf("URL host %s:%s != CONNECT %s:%s", h, p, connectHost, connectPort)
		}
	}
	return nil
}

func sanitizeHeaderVal(v string) string {
	v = strings.TrimSpace(v)
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return v
}
