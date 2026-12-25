package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gitgateway/internal/api"
	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/proxy"
	"gitgateway/internal/store"
)

const (
	mockSaaSHost   = "mock-github.test"
	mockEvilHost   = "private-evil.test"
	mockSSPass     = "gitgw-bench-aes256gcm-secret"
	mockSSHUser    = "bench-user"
	mockCorpDomain = "corp.com"
	maxBlobBytes   = 2 * 1024 * 1024 // 2 MiB per blob (< 16 MiB gitpack single-object cap)
)

type benchProfile struct {
	name             string
	ssPorts          int
	ssWorkers        int
	ssClients        int
	maxInspectBytes  int64
	s1SeqPushes      int
	s1PushKB         int
	s2NormalConc     int
	s2PushConc       int
	s2PushTotal      int
	s2PushMinKB      int
	s2PushMaxKB      int
	s3PushConc       int
	s3PushTotal      int
	s3PushKB         int
	s4aConc          int
	s4aMB            int
	s4bConc          int
	s4bMB            int
	s4cConc          int
	s4cMB            int
	s5DownConc       int
	s5DownTotal      int
	s5DownMB         int
	s6BlockConc      int
	s6BlockTotal     int
	s7NormalConc     int
	s7KillDuration   time.Duration
	s7PreDuration    time.Duration
	s7PostRecoverMax time.Duration
}

func makeProfile(name string) benchProfile {
	if strings.EqualFold(name, "quick") {
		return benchProfile{
			name:             "quick",
			ssPorts:          20,
			ssWorkers:        2,
			ssClients:        2,
			maxInspectBytes:  4 * 1024 * 1024,
			s1SeqPushes:      6,
			s1PushKB:         64,
			s2NormalConc:     12,
			s2PushConc:       4,
			s2PushTotal:      12,
			s2PushMinKB:      64,
			s2PushMaxKB:      256,
			s3PushConc:       6,
			s3PushTotal:      12,
			s3PushKB:         256,
			s4aConc:          2,
			s4aMB:            1,
			s4bConc:          2,
			s4bMB:            2,
			s4cConc:          2,
			s4cMB:            6, // > 4 MiB maxInspectBytes
			s5DownConc:       6,
			s5DownTotal:      12,
			s5DownMB:         1,
			s6BlockConc:      4,
			s6BlockTotal:     8,
			s7NormalConc:     6,
			s7PreDuration:    2 * time.Second,
			s7KillDuration:   7 * time.Second,
			s7PostRecoverMax: 10 * time.Second,
		}
	}
	return benchProfile{
		name:             "4c24g",
		ssPorts:          2000,
		ssWorkers:        4,
		ssClients:        4,
		maxInspectBytes:  64 * 1024 * 1024,
		s1SeqPushes:      20,
		s1PushKB:         64,
		s2NormalConc:     120,
		s2PushConc:       24,
		s2PushTotal:      200,
		s2PushMinKB:      64,
		s2PushMaxKB:      512,
		s3PushConc:       50,
		s3PushTotal:      200,
		s3PushKB:         256,
		s4aConc:          8,
		s4aMB:            16,
		s4bConc:          8,
		s4bMB:            48,
		s4cConc:          4,
		s4cMB:            72, // > 64 MiB maxInspectBytes
		s5DownConc:       40,
		s5DownTotal:      80,
		s5DownMB:         8,
		s6BlockConc:      20,
		s6BlockTotal:     40,
		s7NormalConc:     20,
		s7PreDuration:    3 * time.Second,
		s7KillDuration:   7 * time.Second,
		s7PostRecoverMax: 10 * time.Second,
	}
}

func main() {
	var (
		mode            string
		profileName     string
		quick           bool
		ssRoot          string
		ssPortsFlag     int
		ssWorkersFlag   int
		ssClientsFlag   int
		maxInspectFlag  int64
		reportOut       string
		dataDir         string
		mockUpstream    string
		fixedProxyAddr  string
		fixedAdminAddr  string
		fixedSSHAddr    string
		cryptoLibOpenSL string
	)

	flag.StringVar(&mode, "mode", "run", "Mode: run (orchestrator) or gw (isolated gateway child)")
	flag.StringVar(&profileName, "profile", "4c24g", "Benchmark profile: 4c24g or quick")
	flag.BoolVar(&quick, "quick", false, "Shortcut for --profile=quick")
	flag.StringVar(&ssRoot, "ss-root", "./shadowsocks-python", "Path to shadowsocks-python directory")
	flag.IntVar(&ssPortsFlag, "ss-ports", 0, "Override SS account port count")
	flag.IntVar(&ssWorkersFlag, "ss-workers", 0, "Override SS worker count")
	flag.IntVar(&ssClientsFlag, "ss-clients", 0, "Override sslocal client instance count")
	flag.Int64Var(&maxInspectFlag, "max-inspect-bytes", 0, "Override gitgw max inspect bytes")
	flag.StringVar(&reportOut, "report-out", "", "Markdown report output file path")
	flag.StringVar(&cryptoLibOpenSL, "libopenssl", "", "Optional custom libcrypto path for shadowsocks-python")

	// Child mode flags (--mode=gw)
	flag.StringVar(&dataDir, "data-dir", "", "Gateway data dir (gw mode)")
	flag.StringVar(&mockUpstream, "mock-upstream", "", "Mock HTTPS upstream host:port (gw mode)")
	flag.StringVar(&fixedProxyAddr, "proxy-addr", "127.0.0.1:0", "Gateway proxy listen addr (gw mode)")
	flag.StringVar(&fixedAdminAddr, "admin-addr", "127.0.0.1:0", "Gateway admin listen addr (gw mode)")
	flag.StringVar(&fixedSSHAddr, "ssh-addr", "127.0.0.1:0", "Gateway SSH listen addr (gw mode)")
	flag.Parse()

	if mode == "gw" {
		if err := runGatewayChild(dataDir, mockUpstream, fixedProxyAddr, fixedAdminAddr, fixedSSHAddr, maxInspectFlag); err != nil {
			log.Fatalf("gw child failed: %v", err)
		}
		return
	}

	if quick {
		profileName = "quick"
	}
	prof := makeProfile(profileName)
	if ssPortsFlag > 0 {
		prof.ssPorts = ssPortsFlag
	}
	if ssWorkersFlag > 0 {
		prof.ssWorkers = ssWorkersFlag
	}
	if ssClientsFlag > 0 {
		prof.ssClients = ssClientsFlag
	}
	if maxInspectFlag > 0 {
		prof.maxInspectBytes = maxInspectFlag
	}
	if reportOut == "" {
		reportOut = fmt.Sprintf("bench_report_%s.md", time.Now().Format("20060102_150405"))
	}

	if err := runBenchmark(prof, ssRoot, cryptoLibOpenSL, reportOut); err != nil {
		log.Fatalf("benchmark failed: %v", err)
	}
}

func runGatewayChild(dataDir, mockUpstream, proxyAddr, adminAddr, sshAddr string, maxInspectBytes int64) error {
	if dataDir == "" {
		return errors.New("--data-dir is required in gw mode")
	}
	if maxInspectBytes <= 0 {
		maxInspectBytes = 64 * 1024 * 1024
	}
	cfg := &config.Config{
		ProxyAddr:                  proxyAddr,
		SSHAddr:                    sshAddr,
		AdminAddr:                  adminAddr,
		PublicHost:                 "127.0.0.1",
		DataDir:                    dataDir,
		WebDistDir:                 filepath.Join(dataDir, "empty-web"),
		CorpDomains:                []string{mockCorpDomain},
		MaxInspectBytes:            maxInspectBytes,
		UpstreamInsecureSkipVerify: true,
		TrustedProxyMode:           true,
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("store.Open: %w", err)
	}
	defer st.Close()

	// Ensure mock-github.test is registered as KNOWN_SAAS_HOST exactly once.
	existingWL, err := st.ListWhitelists()
	if err != nil {
		return fmt.Errorf("ListWhitelists: %w", err)
	}
	hasMock := false
	for _, w := range existingWL {
		if w.EntryType == model.WhitelistKnownSaaSHost && strings.EqualFold(w.Value, mockSaaSHost) {
			hasMock = true
			break
		}
	}
	if !hasMock {
		if _, err := st.CreateWhitelist(model.WhitelistEntry{
			EntryType:   model.WhitelistKnownSaaSHost,
			Value:       mockSaaSHost,
			Description: "Bench mock SaaS GitHub",
		}); err != nil {
			return fmt.Errorf("CreateWhitelist: %w", err)
		}
	}

	caMgr, err := ca.LoadOrCreate(cfg.CertsDir())
	if err != nil {
		return fmt.Errorf("ca.LoadOrCreate: %w", err)
	}
	pipe := audit.NewPipeline(st, dlp.NewEngine(cfg.CorpDomains))

	proxyLn, err := net.Listen("tcp", cfg.ProxyAddr)
	if err != nil {
		return fmt.Errorf("listen proxy: %w", err)
	}
	adminLn, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return fmt.Errorf("listen admin: %w", err)
	}

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if mockUpstream != "" {
			if strings.EqualFold(addr, mockSaaSHost+":443") || strings.EqualFold(addr, mockEvilHost+":443") {
				return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, mockUpstream)
			}
		}
		return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
	}

	proxySrv := &http.Server{
		Handler: proxy.NewServerWithOptions(proxy.Options{
			CA:               caMgr,
			Store:            st,
			Pipeline:         pipe,
			MaxInspectBytes:  cfg.MaxInspectBytes,
			UpstreamInsecure: true,
			ListenAddr:       proxyLn.Addr().String(),
			TrustedProxyMode: true,
			DialContext:      dialFn,
		}),
	}
	adminSrv := &http.Server{Handler: api.NewServer(cfg, st, caMgr, pipe)}

	go func() { _ = proxySrv.Serve(proxyLn) }()
	go func() { _ = adminSrv.Serve(adminLn) }()

	fmt.Printf("READY %s %s\n", proxyLn.Addr().String(), adminLn.Addr().String())
	_ = os.Stdout.Sync()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
	return nil
}

// =====================================================================
// Benchmark Orchestrator
// =====================================================================

type mockUpstreamServer struct {
	server        *http.Server
	ln            net.Listener
	addr          string
	ip            string
	port          int
	certPEM       []byte
	allowedPushes atomic.Int64
	allowedBytes  atomic.Int64
	evilHits      atomic.Int64
	normalReqs    atomic.Int64
	downloadBytes atomic.Int64
	downloadChunk []byte
}

func startMockUpstream() (*mockUpstreamServer, error) {
	bindIP := detectNonLoopbackIPv4()
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	return startMockUpstreamOn(bindIP)
}

func startMockUpstreamOn(bindIP string) (*mockUpstreamServer, error) {
	cert, certPEM, err := generateSelfSignedCert(bindIP, []string{mockSaaSHost, mockEvilHost, "localhost"})
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(bindIP, "0"), &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		return nil, err
	}
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(pStr)

	chunk := bytes.Repeat([]byte("GITGW-BENCH-DOWNLOAD-STREAM-0123456789ABCDEF\n"), 22) // 990 bytes
	chunk = append(chunk, bytes.Repeat([]byte("X"), 1024-len(chunk))...)                 // exactly 1024 bytes

	ms := &mockUpstreamServer{
		ln:            ln,
		addr:          ln.Addr().String(),
		ip:            bindIP,
		port:          port,
		certPEM:       certPEM,
		downloadChunk: bytes.Repeat(chunk, 64), // 64 KiB write chunk
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, "/private/"):
			if strings.HasSuffix(p, "/git-receive-pack") || strings.HasSuffix(p, "/info/refs") {
				ms.evilHits.Add(1)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(w, "evil upstream reached", http.StatusOK)

		case strings.HasSuffix(p, "/info/refs"):
			w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
			_, _ = w.Write([]byte("001f# service=git-receive-pack\n0000"))

		case strings.HasSuffix(p, "/git-receive-pack"):
			n, _ := io.Copy(io.Discard, r.Body)
			ms.allowedPushes.Add(1)
			ms.allowedBytes.Add(n)
			w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("000eunpack ok\n0000"))

		case strings.HasPrefix(p, "/download/"):
			mbStr := strings.TrimPrefix(p, "/download/")
			mb, err := strconv.Atoi(mbStr)
			if err != nil || mb <= 0 {
				mb = 1
			}
			total := int64(mb) * 1024 * 1024
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
			w.WriteHeader(http.StatusOK)
			var sent int64
			for sent < total {
				toWrite := int64(len(ms.downloadChunk))
				if total-sent < toWrite {
					toWrite = total - sent
				}
				n, err := w.Write(ms.downloadChunk[:toWrite])
				sent += int64(n)
				if err != nil {
					break
				}
			}
			ms.downloadBytes.Add(sent)

		case strings.HasPrefix(p, "/normal/"):
			kbStr := strings.TrimPrefix(p, "/normal/")
			kb, err := strconv.Atoi(kbStr)
			if err != nil || kb <= 0 {
				kb = 4
			}
			ms.normalReqs.Add(1)
			body := ms.downloadChunk
			total := kb * 1024
			if total <= len(body) {
				body = body[:total]
			} else {
				body = bytes.Repeat([]byte("N"), total)
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)

		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	})

	ms.server = &http.Server{Handler: mux}
	go func() { _ = ms.server.Serve(ln) }()
	return ms, nil
}

func (ms *mockUpstreamServer) close() {
	_ = ms.server.Close()
}

type procSnapshot struct {
	gwRSSKiB      int64
	gwPeakRSSKiB  int64
	gwFD          int
	ssWorkerCount int
	ssTotalRSSKiB int64
	ssMaxRSSKiB   int64
	ssTotalFD     int
	ssMaxFD       int
	ssWorkerPIDs  []int
}

type resourceMonitor struct {
	mu       sync.Mutex
	gwPID    int
	ssPID    int
	stopCh   chan struct{}
	doneCh   chan struct{}
	samples  []procSnapshot
	peakGW   int64
	peakGWFD int
	peakSS   int64
	peakSSFD int
}

func newResourceMonitor(gwPID, ssPID int) *resourceMonitor {
	return &resourceMonitor{
		gwPID:  gwPID,
		ssPID:  ssPID,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
}

func (m *resourceMonitor) setGWPID(pid int) {
	m.mu.Lock()
	m.gwPID = pid
	m.mu.Unlock()
}

func (m *resourceMonitor) start() {
	go func() {
		defer close(m.doneCh)
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for {
			snap := m.sampleOnce()
			m.mu.Lock()
			m.samples = append(m.samples, snap)
			if snap.gwRSSKiB > m.peakGW {
				m.peakGW = snap.gwRSSKiB
			}
			if snap.gwPeakRSSKiB > m.peakGW {
				m.peakGW = snap.gwPeakRSSKiB
			}
			if snap.gwFD > m.peakGWFD {
				m.peakGWFD = snap.gwFD
			}
			if snap.ssTotalRSSKiB > m.peakSS {
				m.peakSS = snap.ssTotalRSSKiB
			}
			if snap.ssMaxFD > m.peakSSFD {
				m.peakSSFD = snap.ssMaxFD
			}
			m.mu.Unlock()
			select {
			case <-m.stopCh:
				return
			case <-tk.C:
			}
		}
	}()
}

func (m *resourceMonitor) stop() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	<-m.doneCh
}

func (m *resourceMonitor) sampleOnce() procSnapshot {
	m.mu.Lock()
	gwPID := m.gwPID
	ssPID := m.ssPID
	m.mu.Unlock()

	var snap procSnapshot
	if gwPID > 0 {
		rss, hwm := readProcRSSKiB(gwPID)
		snap.gwRSSKiB = rss
		snap.gwPeakRSSKiB = hwm
		snap.gwFD = readProcFDCount(gwPID)
	}
	if ssPID > 0 {
		workers := findChildPIDs(ssPID)
		if len(workers) == 0 {
			workers = []int{ssPID}
		}
		snap.ssWorkerPIDs = workers
		snap.ssWorkerCount = len(workers)
		for _, pid := range workers {
			rss, _ := readProcRSSKiB(pid)
			fd := readProcFDCount(pid)
			snap.ssTotalRSSKiB += rss
			if rss > snap.ssMaxRSSKiB {
				snap.ssMaxRSSKiB = rss
			}
			snap.ssTotalFD += fd
			if fd > snap.ssMaxFD {
				snap.ssMaxFD = fd
			}
		}
	}
	return snap
}

func (m *resourceMonitor) peaks() (gwPeakKiB int64, gwPeakFD int, ssPeakTotalKiB int64, ssPeakMaxWorkerFD int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.peakGW, m.peakGWFD, m.peakSS, m.peakSSFD
}

type scenarioResult struct {
	ID         string
	Name       string
	Total      int
	OK         int
	Failed     int
	Duration   time.Duration
	Throughput string
	P50        time.Duration
	P95        time.Duration
	P99        time.Duration
	GWPeakMiB  float64
	SSPeakMiB  float64
	Note       string
	Status     string
}

func runBenchmark(prof benchProfile, ssRoot, libOpenSSL, reportOut string) error {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		return errors.New("python3 not found in PATH")
	}
	ssRootAbs, err := filepath.Abs(ssRoot)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(ssRootAbs, "shadowsocks", "server.py")); err != nil {
		return fmt.Errorf("shadowsocks server.py not found under %s", ssRootAbs)
	}
	selfExe, err := os.Executable()
	if err != nil {
		return err
	}

	curNoFile, maxNoFile := raiseNoFileLimit(65536)
	fmt.Printf("==> System: %s/%s | CPUs: %d | RLIMIT_NOFILE: cur=%d max=%d\n",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), curNoFile, maxNoFile)

	// Automatically downscale ssPorts if current RLIMIT_NOFILE cannot safely hold ssPorts*2 + 1024 sockets.
	maxSafePorts := int((curNoFile - 1024) / 2)
	if maxSafePorts < 10 {
		maxSafePorts = 10
	}
	if prof.ssPorts > maxSafePorts {
		fmt.Printf("==> WARNING: RLIMIT_NOFILE=%d too low for %d SS ports; auto-capping ss-ports to %d (run 'ulimit -n 65536' for full scale)\n",
			curNoFile, prof.ssPorts, maxSafePorts)
		prof.ssPorts = maxSafePorts
	}

	workDir, err := os.MkdirTemp("", "gitgw-bench-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)
	gwDataDir := filepath.Join(workDir, "gw-data")

	// 1. Start Mock HTTPS Upstream
	mockUp, err := startMockUpstream()
	if err != nil {
		return fmt.Errorf("start mock upstream: %w", err)
	}
	defer mockUp.close()
	if mockUp.ip != "127.0.0.1" {
		if c, err := net.DialTimeout("tcp", mockUp.addr, 500*time.Millisecond); err == nil {
			_ = c.Close()
		} else {
			fmt.Printf("==> WARNING: mock upstream on %s not self-dialable (%v); falling back to 127.0.0.1\n", mockUp.addr, err)
			mockUp.close()
			mockUp, err = startMockUpstreamOn("127.0.0.1")
			if err != nil {
				return fmt.Errorf("restart mock upstream on loopback: %w", err)
			}
		}
	}
	fmt.Printf("==> Mock HTTPS Upstream listening on https://%s (non-loopback=%v)\n", mockUp.addr, mockUp.ip != "127.0.0.1")

	// 2. Reserve fixed proxy & admin ports for gw child (so restarting gw in S7 keeps exact same ports)
	proxyAddr, err := reserveFreeLoopbackAddr()
	if err != nil {
		return err
	}
	adminAddr, err := reserveFreeLoopbackAddr()
	if err != nil {
		return err
	}
	sshAddr, err := reserveFreeLoopbackAddr()
	if err != nil {
		return err
	}

	gwProc, err := startGWChild(selfExe, gwDataDir, mockUp.addr, proxyAddr, adminAddr, sshAddr, prof.maxInspectBytes)
	if err != nil {
		return fmt.Errorf("start gw child: %w", err)
	}
	defer func() {
		if gwProc != nil && gwProc.Process != nil {
			_ = gwProc.Process.Kill()
			_, _ = gwProc.Process.Wait()
		}
	}()
	fmt.Printf("==> Isolated GitGateway child PID=%d proxy=%s admin=%s maxInspect=%d MiB\n",
		gwProc.Process.Pid, proxyAddr, adminAddr, prof.maxInspectBytes/(1024*1024))

	// Fetch GW CA cert and build strict RootCAs pool (GW CA + Mock CA)
	adminClient := &http.Client{Timeout: 10 * time.Second}
	gwCAPEM, err := fetchBytes(adminClient, "http://"+adminAddr+"/api/v1/enroll/ca.crt")
	if err != nil {
		return fmt.Errorf("fetch gw CA: %w", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(gwCAPEM) {
		return errors.New("failed to parse gw CA PEM")
	}
	if !rootPool.AppendCertsFromPEM(mockUp.certPEM) {
		return errors.New("failed to parse mock CA PEM")
	}

	// 3. Allocate SS server account ports & start ssserver
	ssPorts, err := allocateFreePorts(prof.ssPorts)
	if err != nil {
		return fmt.Errorf("allocate %d SS ports: %w", prof.ssPorts, err)
	}
	portPasswords := make(map[string]string, len(ssPorts))
	portUsers := make(map[string]string, len(ssPorts))
	for i, p := range ssPorts {
		ps := strconv.Itoa(p)
		portPasswords[ps] = mockSSPass
		portUsers[ps] = fmt.Sprintf("emp-%04d", i+1)
	}
	ssCfg := map[string]any{
		"server":        "127.0.0.1",
		"method":        "aes-256-gcm",
		"timeout":       120,
		"workers":       prof.ssWorkers,
		"port_password": portPasswords,
		"port_users":    portUsers,
		"gitgateway": map[string]any{
			"proxy":       proxyAddr,
			"node_id":     "bench-arm",
			"https_hosts": []string{mockSaaSHost, mockEvilHost},
		},
	}
	ssCfgPath := filepath.Join(workDir, "ss-server.json")
	if err := writeJSONFile(ssCfgPath, ssCfg); err != nil {
		return err
	}
	ssArgs := []string{"-B", filepath.Join(ssRootAbs, "shadowsocks", "server.py"), "-c", ssCfgPath, "-q"}
	if libOpenSSL != "" {
		ssArgs = append(ssArgs, "--libopenssl", libOpenSSL)
	}
	ssCmd := exec.Command(pyBin, ssArgs...)
	ssCmd.Env = append(os.Environ(), "PYTHONPATH="+ssRootAbs)
	var ssLogBuf bytes.Buffer
	ssCmd.Stdout = &ssLogBuf
	ssCmd.Stderr = &ssLogBuf
	if err := ssCmd.Start(); err != nil {
		return fmt.Errorf("start ssserver: %w", err)
	}
	defer func() {
		_ = ssCmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _, _ = ssCmd.Process.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = ssCmd.Process.Kill()
		}
	}()

	// Wait until first and last SS ports accept TCP
	for _, checkPort := range []int{ssPorts[0], ssPorts[len(ssPorts)-1]} {
		if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", checkPort), 20*time.Second); err != nil {
			return fmt.Errorf("ssserver port %d not ready: %w (logs: %s)", checkPort, err, ssLogBuf.String())
		}
	}
	time.Sleep(800 * time.Millisecond)

	// 4. Start N sslocal instances spread across account ports
	clientCount := prof.ssClients
	if clientCount > len(ssPorts) {
		clientCount = len(ssPorts)
	}
	localPorts := make([]int, 0, clientCount)
	var localCmds []*exec.Cmd
	defer func() {
		for _, c := range localCmds {
			if c.Process != nil {
				_ = c.Process.Kill()
				_, _ = c.Process.Wait()
			}
		}
	}()
	for i := 0; i < clientCount; i++ {
		targetSSPort := ssPorts[i%len(ssPorts)]
		lp, err := reserveFreePortInt()
		if err != nil {
			return err
		}
		lcfgPath := filepath.Join(workDir, fmt.Sprintf("ss-local-%d.json", i))
		if err := writeJSONFile(lcfgPath, map[string]any{
			"server":        "127.0.0.1",
			"server_port":   targetSSPort,
			"local_address": "127.0.0.1",
			"local_port":    lp,
			"password":      mockSSPass,
			"method":        "aes-256-gcm",
			"timeout":       120,
		}); err != nil {
			return err
		}
		lArgs := []string{"-B", filepath.Join(ssRootAbs, "shadowsocks", "local.py"), "-c", lcfgPath, "-q"}
		if libOpenSSL != "" {
			lArgs = append(lArgs, "--libopenssl", libOpenSSL)
		}
		lc := exec.Command(pyBin, lArgs...)
		lc.Env = append(os.Environ(), "PYTHONPATH="+ssRootAbs)
		if err := lc.Start(); err != nil {
			return fmt.Errorf("start sslocal %d: %w", i, err)
		}
		localCmds = append(localCmds, lc)
		if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", lp), 10*time.Second); err != nil {
			return fmt.Errorf("sslocal %d not ready: %w", i, err)
		}
		localPorts = append(localPorts, lp)
	}

	// Build direct & SOCKS5h HTTP client pools
	directClient := &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			TLSClientConfig:     &tls.Config{RootCAs: rootPool},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if strings.EqualFold(addr, mockSaaSHost+":443") {
					return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, mockUp.addr)
				}
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
			},
		},
	}

	socksPool := make([]*http.Client, 0, len(localPorts))
	for _, lp := range localPorts {
		socksAddr := fmt.Sprintf("127.0.0.1:%d", lp)
		socksPool = append(socksPool, newSOCKS5hHTTPClient(socksAddr, rootPool, 90*time.Second))
	}
	var poolIdx atomic.Uint64
	pickClient := func() *http.Client {
		return socksPool[poolIdx.Add(1)%uint64(len(socksPool))]
	}
	// Shorter-timeout pool for fault-injection probes
	socksFastPool := make([]*http.Client, 0, len(localPorts))
	for _, lp := range localPorts {
		socksFastPool = append(socksFastPool, newSOCKS5hHTTPClient(fmt.Sprintf("127.0.0.1:%d", lp), rootPool, 12*time.Second))
	}
	pickFastClient := func() *http.Client {
		return socksFastPool[poolIdx.Add(1)%uint64(len(socksFastPool))]
	}

	// Start background resource monitor
	mon := newResourceMonitor(gwProc.Process.Pid, ssCmd.Process.Pid)
	baseline := mon.sampleOnce()
	mon.start()
	defer mon.stop()

	fmt.Printf("==> Baseline: ssPorts=%d workers=%d (observed=%d) ssTotalRSS=%.1f MiB ssMaxFD=%d gwRSS=%.1f MiB gwFD=%d\n",
		prof.ssPorts, prof.ssWorkers, baseline.ssWorkerCount,
		float64(baseline.ssTotalRSSKiB)/1024, baseline.ssMaxFD,
		float64(baseline.gwRSSKiB)/1024, baseline.gwFD)

	var (
		results               []scenarioResult
		expectedAllowedAudits int64
		expectedBlockedAudits int64
		dbQueryErrors         atomic.Int64
		dbQueryCount          atomic.Int64
		normalBypassEnabled   = mockUp.ip != "127.0.0.1"
	)

	// Pre-build reusable payloads once so CPU isn't wasted generating random bytes during push loops.
	fmt.Println("==> Generating authentic Git PACK v2 payloads...")
	p64K, err := buildGitPushPayload(prof.s1PushKB*1024, "bench-64k")
	if err != nil {
		return err
	}
	p256K, err := buildGitPushPayload(prof.s3PushKB*1024, "bench-256k")
	if err != nil {
		return err
	}
	pSmallRange := make([][]byte, 4)
	for i := 0; i < 4; i++ {
		szKB := prof.s2PushMinKB + (prof.s2PushMaxKB-prof.s2PushMinKB)*i/3
		pSmallRange[i], err = buildGitPushPayload(szKB*1024, fmt.Sprintf("bench-mix-%d", i))
		if err != nil {
			return err
		}
	}
	pS4a, err := buildGitPushPayload(prof.s4aMB*1024*1024, "bench-s4a")
	if err != nil {
		return err
	}
	pS4b, err := buildGitPushPayload(prof.s4bMB*1024*1024, "bench-s4b")
	if err != nil {
		return err
	}
	pS4c, err := buildGitPushPayload(prof.s4cMB*1024*1024, "bench-s4c-overlimit")
	if err != nil {
		return err
	}
	pEvil, err := buildGitPushPayload(64*1024, "bench-evil")
	if err != nil {
		return err
	}
	fmt.Printf("    payload sizes: s1=%s s3=%s s4a=%s s4b=%s s4c=%s\n",
		fmtBytes(len(p64K)), fmtBytes(len(p256K)), fmtBytes(len(pS4a)), fmtBytes(len(pS4b)), fmtBytes(len(pS4c)))

	// -------- S1: Direct vs Proxy Latency Baseline --------
	fmt.Println("==> Running S1: Baseline latency (Direct vs SS+GitGateway)...")
	s1Direct := runPushBatch(directClient, mockSaaSHost, "org/s1-direct", p64K, 1, prof.s1SeqPushes)
	s1Proxy := runPushBatch(pickClient(), mockSaaSHost, "org/s1-proxy", p64K, 1, prof.s1SeqPushes)
	expectedAllowedAudits += int64(s1Proxy.ok)
	results = append(results,
		scenarioResult{
			ID: "S1a", Name: "直连基线 Push (无代理)", Total: prof.s1SeqPushes, OK: s1Direct.ok, Failed: s1Direct.failed,
			Duration: s1Direct.dur, Throughput: fmtThroughput(int64(s1Direct.ok)*int64(len(p64K)), s1Direct.dur),
			P50: percentile(s1Direct.lats, 0.50), P95: percentile(s1Direct.lats, 0.95), P99: percentile(s1Direct.lats, 0.99),
			Note: appendErrNote(fmt.Sprintf("%d KiB 真实 PACK", prof.s1PushKB), s1Direct.firstErr), Status: passFail(s1Direct.failed == 0),
		},
		scenarioResult{
			ID: "S1b", Name: "经 SS+GW Push (基线)", Total: prof.s1SeqPushes, OK: s1Proxy.ok, Failed: s1Proxy.failed,
			Duration: s1Proxy.dur, Throughput: fmtThroughput(int64(s1Proxy.ok)*int64(len(p64K)), s1Proxy.dur),
			P50: percentile(s1Proxy.lats, 0.50), P95: percentile(s1Proxy.lats, 0.95), P99: percentile(s1Proxy.lats, 0.99),
			Note:   appendErrNote(fmt.Sprintf("代理额外开销 p50: +%v", (percentile(s1Proxy.lats, 0.50)-percentile(s1Direct.lats, 0.50)).Round(time.Millisecond)), s1Proxy.firstErr),
			Status: passFail(s1Proxy.failed == 0),
		},
	)

	// -------- S2: Thousands-of-Users Daily Peak Mixed Workload --------
	fmt.Printf("==> Running S2: Daily peak mixed (%d normal + %d push conc + admin API polling)...\n", prof.s2NormalConc, prof.s2PushConc)
	s2StartGW, _, s2StartSS, _ := mon.peaks()
	_ = s2StartGW
	_ = s2StartSS
	s2Ctx, s2Cancel := context.WithCancel(context.Background())
	var s2NormalOK, s2NormalErr atomic.Int64
	var s2NormalWG sync.WaitGroup
	if normalBypassEnabled {
		normalURL := fmt.Sprintf("https://%s:%d/normal/8", mockUp.ip, mockUp.port)
		for i := 0; i < prof.s2NormalConc; i++ {
			s2NormalWG.Add(1)
			go func() {
				defer s2NormalWG.Done()
				c := pickFastClient()
				for s2Ctx.Err() == nil {
					if err := doGETDiscard(s2Ctx, c, normalURL); err != nil {
						if s2Ctx.Err() == nil {
							s2NormalErr.Add(1)
						}
					} else {
						s2NormalOK.Add(1)
					}
				}
			}()
		}
	}
	// Concurrent Admin API polling to exercise SQLite single-connection contention
	var adminWG sync.WaitGroup
	adminWG.Add(1)
	go func() {
		defer adminWG.Done()
		tk := time.NewTicker(1 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-s2Ctx.Done():
				return
			case <-tk.C:
				for _, ep := range []string{"/api/v1/stats", "/api/v1/audits?limit=20"} {
					dbQueryCount.Add(1)
					if _, err := fetchBytes(adminClient, "http://"+adminAddr+ep); err != nil {
						dbQueryErrors.Add(1)
					}
				}
			}
		}
	}()

	s2Push := runPushBatchMulti(pickClient, mockSaaSHost, "org/s2-mix", pSmallRange, prof.s2PushConc, prof.s2PushTotal)
	s2Cancel()
	s2NormalWG.Wait()
	adminWG.Wait()
	expectedAllowedAudits += int64(s2Push.ok)
	s2Snap := mon.sampleOnce()
	s2Note := fmt.Sprintf("普通 HTTPS ok=%d err=%d | 看板API查询=%d err=%d", s2NormalOK.Load(), s2NormalErr.Load(), dbQueryCount.Load(), dbQueryErrors.Load())
	if !normalBypassEnabled {
		s2Note = fmt.Sprintf("跳过非回环普通 HTTPS（无外网 IPv4）| 看板API查询=%d err=%d", dbQueryCount.Load(), dbQueryErrors.Load())
	}
	results = append(results, scenarioResult{
		ID: "S2", Name: "日常高峰混合流量", Total: prof.s2PushTotal, OK: s2Push.ok, Failed: s2Push.failed,
		Duration: s2Push.dur, Throughput: fmtThroughput(s2Push.bytesOK, s2Push.dur),
		P50: percentile(s2Push.lats, 0.50), P95: percentile(s2Push.lats, 0.95), P99: percentile(s2Push.lats, 0.99),
		GWPeakMiB: float64(s2Snap.gwRSSKiB) / 1024, SSPeakMiB: float64(s2Snap.ssTotalRSSKiB) / 1024,
		Note: appendErrNote(s2Note, s2Push.firstErr), Status: passFail(s2Push.failed == 0 && s2NormalErr.Load() == 0 && dbQueryErrors.Load() == 0),
	})

	// -------- S3: Pre-EOD Burst Push Storm --------
	fmt.Printf("==> Running S3: Burst push storm (%d conc, %d total)...\n", prof.s3PushConc, prof.s3PushTotal)
	s3Push := runPushBatchFn(pickClient, mockSaaSHost, "org/s3-burst", p256K, prof.s3PushConc, prof.s3PushTotal)
	expectedAllowedAudits += int64(s3Push.ok)
	s3Snap := mon.sampleOnce()
	results = append(results, scenarioResult{
		ID: "S3", Name: "下班高峰突发 Push", Total: prof.s3PushTotal, OK: s3Push.ok, Failed: s3Push.failed,
		Duration: s3Push.dur, Throughput: fmtThroughput(s3Push.bytesOK, s3Push.dur),
		P50: percentile(s3Push.lats, 0.50), P95: percentile(s3Push.lats, 0.95), P99: percentile(s3Push.lats, 0.99),
		GWPeakMiB: float64(s3Snap.gwRSSKiB) / 1024, SSPeakMiB: float64(s3Snap.ssTotalRSSKiB) / 1024,
		Note: appendErrNote(fmt.Sprintf("%d KiB × %d 并发", prof.s3PushKB, prof.s3PushConc), s3Push.firstErr), Status: passFail(s3Push.failed == 0),
	})

	// -------- S4: Concurrent Large-Pack Push & Fail-Open Over-Limit --------
	for _, tc := range []struct {
		id, name string
		conc     int
		payload  []byte
		note     string
	}{
		{"S4a", fmt.Sprintf("大包并发 Push (%d×%d MiB)", prof.s4aConc, prof.s4aMB), prof.s4aConc, pS4a, "常规大包"},
		{"S4b", fmt.Sprintf("大包并发 Push (%d×%d MiB)", prof.s4bConc, prof.s4bMB), prof.s4bConc, pS4b, "逼近捕获上限"},
		{"S4c", fmt.Sprintf("超限 Fail-Open (%d×%d MiB)", prof.s4cConc, prof.s4cMB), prof.s4cConc, pS4c, fmt.Sprintf("超 %d MiB 截断上限仍放行", prof.maxInspectBytes/(1024*1024))},
	} {
		fmt.Printf("==> Running %s: %s...\n", tc.id, tc.name)
		// Snapshot peak before sub-test by sampling right after
		res := runPushBatchFn(pickClient, mockSaaSHost, "org/"+strings.ToLower(tc.id), tc.payload, tc.conc, tc.conc)
		expectedAllowedAudits += int64(res.ok)
		snap := mon.sampleOnce()
		results = append(results, scenarioResult{
			ID: tc.id, Name: tc.name, Total: tc.conc, OK: res.ok, Failed: res.failed,
			Duration: res.dur, Throughput: fmtThroughput(res.bytesOK, res.dur),
			P50: percentile(res.lats, 0.50), P95: percentile(res.lats, 0.95), P99: percentile(res.lats, 0.99),
			GWPeakMiB: float64(snap.gwPeakRSSKiB) / 1024, SSPeakMiB: float64(snap.ssTotalRSSKiB) / 1024,
			Note: appendErrNote(tc.note, res.firstErr), Status: passFail(res.failed == 0),
		})
	}

	// -------- S5: Concurrent Download / Clone Throughput --------
	fmt.Printf("==> Running S5: Download throughput (%d conc × %d req × %d MiB)...\n", prof.s5DownConc, prof.s5DownTotal, prof.s5DownMB)
	s5Res := runDownloadBatch(pickClient, fmt.Sprintf("https://%s/download/%d", mockSaaSHost, prof.s5DownMB), prof.s5DownConc, prof.s5DownTotal)
	s5Snap := mon.sampleOnce()
	results = append(results, scenarioResult{
		ID: "S5", Name: fmt.Sprintf("集中拉取下载吞吐 (%d MiB)", prof.s5DownMB), Total: prof.s5DownTotal, OK: s5Res.ok, Failed: s5Res.failed,
		Duration: s5Res.dur, Throughput: fmtThroughput(s5Res.bytesOK, s5Res.dur),
		P50: percentile(s5Res.lats, 0.50), P95: percentile(s5Res.lats, 0.95), P99: percentile(s5Res.lats, 0.99),
		GWPeakMiB: float64(s5Snap.gwRSSKiB) / 1024, SSPeakMiB: float64(s5Snap.ssTotalRSSKiB) / 1024,
		Note: "经 SS+GW 全程 TLS 验签流式下载", Status: passFail(s5Res.failed == 0),
	})

	// -------- S6: Concurrent Self-Hosted Private Repo Honeypot Block --------
	fmt.Printf("==> Running S6: Honeypot block zero-leak (%d conc, %d total)...\n", prof.s6BlockConc, prof.s6BlockTotal)
	evilBefore := mockUp.evilHits.Load()
	s6Res := runEvilBlockBatch(pickClient, mockEvilHost, "private/secret-app", pEvil, prof.s6BlockConc, prof.s6BlockTotal)
	evilAfter := mockUp.evilHits.Load()
	evilDelta := evilAfter - evilBefore
	expectedBlockedAudits += int64(s6Res.ok)
	results = append(results, scenarioResult{
		ID: "S6", Name: "私服蜜罐阻断零外泄", Total: prof.s6BlockTotal, OK: s6Res.ok, Failed: s6Res.failed,
		Duration: s6Res.dur, Throughput: fmtThroughput(int64(s6Res.ok)*int64(len(pEvil)), s6Res.dur),
		P50: percentile(s6Res.lats, 0.50), P95: percentile(s6Res.lats, 0.95), P99: percentile(s6Res.lats, 0.99),
		Note:   fmt.Sprintf("私服上游命中=%d (必须=0)", evilDelta),
		Status: passFail(s6Res.failed == 0 && evilDelta == 0),
	})

	// -------- S7: Fault Injection (SIGKILL gitgw) & Recovery --------
	fmt.Println("==> Running S7: Fault injection (SIGKILL gitgw -> verify normal HTTPS isolated -> restart & recover)...")
	s7Start := time.Now()
	s7Ctx, s7Cancel := context.WithCancel(context.Background())
	var s7NormalOK, s7NormalErr atomic.Int64
	var s7NormalWG sync.WaitGroup
	if normalBypassEnabled {
		normalURL := fmt.Sprintf("https://%s:%d/normal/4", mockUp.ip, mockUp.port)
		for i := 0; i < prof.s7NormalConc; i++ {
			s7NormalWG.Add(1)
			go func() {
				defer s7NormalWG.Done()
				c := pickFastClient()
				for s7Ctx.Err() == nil {
					if err := doGETDiscard(s7Ctx, c, normalURL); err != nil {
						if s7Ctx.Err() == nil {
							s7NormalErr.Add(1)
						}
					} else {
						s7NormalOK.Add(1)
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
	}
	time.Sleep(prof.s7PreDuration)

	// Kill gitgw abruptly
	if err := gwProc.Process.Kill(); err != nil {
		s7Cancel()
		return fmt.Errorf("kill gw child: %w", err)
	}
	_, _ = gwProc.Process.Wait()
	gwProc = nil
	mon.setGWPID(0)

	// Confirm Git push fails fast during outage without hanging sslink
	outagePushStart := time.Now()
	outagePushErr := doSinglePush(pickFastClient(), mockSaaSHost, "org/s7-outage", p64K)
	outagePushDur := time.Since(outagePushStart)
	time.Sleep(prof.s7KillDuration)

	// Restart gitgw on the exact same dataDir & ports
	gwProc, err = startGWChild(selfExe, gwDataDir, mockUp.addr, proxyAddr, adminAddr, sshAddr, prof.maxInspectBytes)
	if err != nil {
		s7Cancel()
		return fmt.Errorf("restart gw child: %w", err)
	}
	mon.setGWPID(gwProc.Process.Pid)

	// Wait for Git push to recover
	recoverDeadline := time.Now().Add(prof.s7PostRecoverMax)
	recovered := false
	for time.Now().Before(recoverDeadline) {
		if err := doSinglePush(pickFastClient(), mockSaaSHost, "org/s7-recover", p64K); err == nil {
			recovered = true
			expectedAllowedAudits++
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	s7Cancel()
	s7NormalWG.Wait()

	s7OK := 0
	s7Fail := 0
	if outagePushErr != nil && recovered && s7NormalErr.Load() == 0 {
		s7OK = 1
	} else {
		s7Fail = 1
	}
	s7Note := fmt.Sprintf("故障期间普通HTTPS ok=%d err=%d | 故障推送报错=%v (%v) | 重启恢复=%v",
		s7NormalOK.Load(), s7NormalErr.Load(), outagePushErr != nil, outagePushDur.Round(time.Millisecond), recovered)
	if !normalBypassEnabled {
		s7Note = fmt.Sprintf("无非回环IPv4跳过普通HTTPS | 故障推送报错=%v (%v) | 重启恢复=%v",
			outagePushErr != nil, outagePushDur.Round(time.Millisecond), recovered)
	}
	results = append(results, scenarioResult{
		ID: "S7", Name: "故障注入与自恢复", Total: 1, OK: s7OK, Failed: s7Fail,
		Duration: time.Since(s7Start), Throughput: "-",
		Note: s7Note, Status: passFail(s7Fail == 0),
	})

	// -------- Audit Integrity Catch-up Check --------
	fmt.Println("==> Waiting for async audit pipeline to flush into SQLite...")
	expectedTotal := expectedAllowedAudits + expectedBlockedAudits
	flushStart := time.Now()
	var stats model.DashboardStats
	flushDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(flushDeadline) {
		raw, err := fetchBytes(adminClient, "http://"+adminAddr+"/api/v1/stats")
		if err == nil {
			_ = json.Unmarshal(raw, &stats)
			if stats.TotalPushes >= expectedTotal {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	flushDur := time.Since(flushStart)

	// Wait for idle sockets to drain & capture post-bench FD/RSS
	time.Sleep(2 * time.Second)
	post := mon.sampleOnce()
	gwPeakKiB, gwPeakFD, ssPeakTotalKiB, ssPeakMaxWorkerFD := mon.peaks()
	dbSizeBytes := measureDBFootprint(gwDataDir)

	// Generate Markdown report
	md := renderMarkdownReport(prof, baseline, post, gwPeakKiB, gwPeakFD, ssPeakTotalKiB, ssPeakMaxWorkerFD,
		results, stats, expectedTotal, expectedAllowedAudits, expectedBlockedAudits, flushDur, dbSizeBytes, mockUp.evilHits.Load())

	fmt.Println()
	fmt.Println(md)
	if err := os.WriteFile(reportOut, []byte(md), 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Printf("==> Report saved to %s\n", reportOut)
	return nil
}

// =====================================================================
// Workload runners
// =====================================================================

type batchStats struct {
	ok       int
	failed   int
	bytesOK  int64
	dur      time.Duration
	lats     []time.Duration
	firstErr string
}

func runPushBatch(client *http.Client, host, repo string, payload []byte, conc, total int) batchStats {
	return runPushBatchFn(func() *http.Client { return client }, host, repo, payload, conc, total)
}

func runPushBatchFn(pick func() *http.Client, host, repo string, payload []byte, conc, total int) batchStats {
	return runPushBatchMulti(pick, host, repo, [][]byte{payload}, conc, total)
}

func runPushBatchMulti(pick func() *http.Client, host, repo string, payloads [][]byte, conc, total int) batchStats {
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		mu       sync.Mutex
		okCnt    int
		failCnt  int
		bytesOK  int64
		firstErr string
		lats     = make([]time.Duration, 0, total)
		wg       sync.WaitGroup
	)
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				pl := payloads[idx%len(payloads)]
				t0 := time.Now()
				err := doSinglePush(pick(), host, fmt.Sprintf("%s-%d", repo, idx), pl)
				d := time.Since(t0)
				mu.Lock()
				if err == nil {
					okCnt++
					bytesOK += int64(len(pl))
					lats = append(lats, d)
				} else {
					failCnt++
					if firstErr == "" {
						firstErr = err.Error()
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return batchStats{ok: okCnt, failed: failCnt, bytesOK: bytesOK, dur: time.Since(start), lats: lats, firstErr: firstErr}
}

func doSinglePush(client *http.Client, host, repo string, payload []byte) error {
	url := fmt.Sprintf("https://%s/%s.git/git-receive-pack", host, repo)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	req.ContentLength = int64(len(payload))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if !bytes.Contains(body, []byte("unpack ok")) {
		return fmt.Errorf("missing unpack ok in %q", string(body))
	}
	return nil
}

func runEvilBlockBatch(pick func() *http.Client, host, repo string, payload []byte, conc, total int) batchStats {
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		mu      sync.Mutex
		okCnt   int
		failCnt int
		lats    = make([]time.Duration, 0, total)
		wg      sync.WaitGroup
	)
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				url := fmt.Sprintf("https://%s/%s-%d.git/git-receive-pack", host, repo, idx)
				req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
				if err != nil {
					mu.Lock()
					failCnt++
					mu.Unlock()
					continue
				}
				req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
				req.ContentLength = int64(len(payload))
				t0 := time.Now()
				resp, err := pick().Do(req)
				var body []byte
				if err == nil {
					body, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
				d := time.Since(t0)
				mu.Lock()
				if err == nil && resp.StatusCode == http.StatusOK && strings.Contains(string(body), "GitGateway 安全阻断") {
					okCnt++
					lats = append(lats, d)
				} else {
					failCnt++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return batchStats{ok: okCnt, failed: failCnt, dur: time.Since(start), lats: lats}
}

func runDownloadBatch(pick func() *http.Client, url string, conc, total int) batchStats {
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		mu      sync.Mutex
		okCnt   int
		failCnt int
		bytesOK int64
		lats    = make([]time.Duration, 0, total)
		wg      sync.WaitGroup
	)
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				t0 := time.Now()
				resp, err := pick().Get(url)
				var n int64
				if err == nil {
					n, err = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				d := time.Since(t0)
				mu.Lock()
				if err == nil && resp.StatusCode == http.StatusOK && n > 0 {
					okCnt++
					bytesOK += n
					lats = append(lats, d)
				} else {
					failCnt++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return batchStats{ok: okCnt, failed: failCnt, bytesOK: bytesOK, dur: time.Since(start), lats: lats}
}

func doGETDiscard(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// =====================================================================
// Authentic Git pkt-line + PACK v2 payload builder
// =====================================================================

type packObj struct {
	typ  int
	data []byte
	sha  [20]byte
}

// buildGitPushPayload creates a valid Git smart receive-pack payload with pkt-line ref command,
// PACK v2 header, zlib-compressed commit/tree/blob objects (each blob <= 2 MiB), and trailing SHA-1 checksum.
func buildGitPushPayload(targetBytes int, label string) ([]byte, error) {
	if targetBytes < 1024 {
		targetBytes = 1024
	}
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano() + int64(targetBytes)))

	makeObj := func(typ int, typName string, data []byte) packObj {
		h := sha1.New()
		fmt.Fprintf(h, "%s %d\x00", typName, len(data))
		h.Write(data)
		var sum [20]byte
		copy(sum[:], h.Sum(nil))
		return packObj{typ: typ, data: data, sha: sum}
	}

	var objs []packObj
	type treeItem struct {
		name string
		sha  [20]byte
	}
	var treeItems []treeItem

	// Include a realistic source text file triggering DLP rules (corp email + sample AWS key)
	srcText := fmt.Sprintf("package main\n// %s\nconst SampleKey = \"AKIAIOSFODNN7EXAMPLE\"\n", label)
	srcBlob := makeObj(3, "blob", []byte(srcText))
	objs = append(objs, srcBlob)
	treeItems = append(treeItems, treeItem{name: "main.go", sha: srcBlob.sha})

	remaining := targetBytes - len(srcText)
	chunkIdx := 0
	for remaining > 0 {
		sz := remaining
		if sz > maxBlobBytes {
			sz = maxBlobBytes
		}
		buf := make([]byte, sz)
		// Pseudo-random bytes keep wire size close to targetBytes (incompressible by zlib)
		rng.Read(buf)
		b := makeObj(3, "blob", buf)
		objs = append(objs, b)
		treeItems = append(treeItems, treeItem{name: fmt.Sprintf("asset_%03d.bin", chunkIdx), sha: b.sha})
		remaining -= sz
		chunkIdx++
	}

	sort.Slice(treeItems, func(i, j int) bool { return treeItems[i].name < treeItems[j].name })
	var treeBuf bytes.Buffer
	for _, it := range treeItems {
		fmt.Fprintf(&treeBuf, "100644 %s\x00", it.name)
		treeBuf.Write(it.sha[:])
	}
	treeObj := makeObj(2, "tree", treeBuf.Bytes())
	objs = append(objs, treeObj)

	nowUnix := time.Now().Unix()
	commitText := fmt.Sprintf("tree %s\nauthor Bench User <bench@%s> %d +0000\ncommitter Bench User <bench@%s> %d +0000\n\nbench push %s\n",
		hex.EncodeToString(treeObj.sha[:]), mockCorpDomain, nowUnix, mockCorpDomain, nowUnix, label)
	commitObj := makeObj(1, "commit", []byte(commitText))
	objs = append(objs, commitObj)

	var out bytes.Buffer
	refCmd := fmt.Sprintf("%s %s refs/heads/bench\x00report-status\n",
		strings.Repeat("0", 40), hex.EncodeToString(commitObj.sha[:]))
	fmt.Fprintf(&out, "%04x%s0000", len(refCmd)+4, refCmd)

	var packBuf bytes.Buffer
	packBuf.WriteString("PACK")
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], 2)
	packBuf.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], uint32(len(objs)))
	packBuf.Write(u32[:])

	for _, o := range objs {
		writePackObjHeader(&packBuf, o.typ, len(o.data))
		zw := zlib.NewWriter(&packBuf)
		if _, err := zw.Write(o.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
	}
	packSum := sha1.Sum(packBuf.Bytes())
	packBuf.Write(packSum[:])
	out.Write(packBuf.Bytes())
	return out.Bytes(), nil
}

func writePackObjHeader(w *bytes.Buffer, objType, size int) {
	c := byte((objType << 4) | (size & 0x0f))
	size >>= 4
	for size > 0 {
		w.WriteByte(c | 0x80)
		c = byte(size & 0x7f)
		size >>= 7
	}
	w.WriteByte(c)
}

// =====================================================================
// SOCKS5h HTTP client & helpers
// =====================================================================

func newSOCKS5hHTTPClient(socksAddr string, rootPool *x509.CertPool, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives:     false,
			MaxIdleConns:          256,
			MaxIdleConnsPerHost:   256,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{RootCAs: rootPool},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialSOCKS5h(ctx, socksAddr, addr)
			},
		},
	}
}

func dialSOCKS5h(ctx context.Context, socksAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid host length %q", host)
	}

	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	defer func() {
		if err != nil {
			_ = c.Close()
		} else {
			_ = c.SetDeadline(time.Time{})
		}
	}()

	// Greeting: SOCKS5, 1 method, no-auth
	if _, err = c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	var mResp [2]byte
	if _, err = io.ReadFull(c, mResp[:]); err != nil {
		return nil, err
	}
	if mResp[0] != 0x05 || mResp[1] != 0x00 {
		err = fmt.Errorf("socks5 auth rejected: %v", mResp)
		return nil, err
	}

	// CONNECT using ATYP=0x03 (domain name) so ssserver receives hostname!
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err = c.Write(req); err != nil {
		return nil, err
	}

	var hdr [4]byte
	if _, err = io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		err = fmt.Errorf("socks5 connect failed: rep=%d", hdr[1])
		return nil, err
	}
	var discard int
	switch hdr[3] {
	case 0x01:
		discard = 4 + 2
	case 0x04:
		discard = 16 + 2
	case 0x03:
		var ln [1]byte
		if _, err = io.ReadFull(c, ln[:]); err != nil {
			return nil, err
		}
		discard = int(ln[0]) + 2
	default:
		err = fmt.Errorf("unknown socks5 atyp=%d", hdr[3])
		return nil, err
	}
	if _, err = io.CopyN(io.Discard, c, int64(discard)); err != nil {
		return nil, err
	}
	return c, nil
}

func startGWChild(selfExe, dataDir, mockUpstream, proxyAddr, adminAddr, sshAddr string, maxInspectBytes int64) (*exec.Cmd, error) {
	cmd := exec.Command(selfExe,
		"--mode=gw",
		"--data-dir", dataDir,
		"--mock-upstream", mockUpstream,
		"--proxy-addr", proxyAddr,
		"--admin-addr", adminAddr,
		"--ssh-addr", sshAddr,
		"--max-inspect-bytes", strconv.FormatInt(maxInspectBytes, 10),
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	readyCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 256)
		n, err := stdout.Read(buf)
		if err != nil {
			readyCh <- fmt.Errorf("gw stdout read: %w (stderr: %s)", err, errBuf.String())
			return
		}
		if !strings.HasPrefix(string(buf[:n]), "READY ") {
			readyCh <- fmt.Errorf("unexpected gw ready line: %q (stderr: %s)", string(buf[:n]), errBuf.String())
			return
		}
		readyCh <- nil
	}()
	select {
	case err := <-readyCh:
		if err != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			return nil, err
		}
		return cmd, nil
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return nil, fmt.Errorf("gw child ready timeout (stderr: %s)", errBuf.String())
	}
}

func generateSelfSignedCert(ipStr string, dnsNames []string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "GitGateway Bench Mock CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
	}
	if ip := net.ParseIP(ipStr); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certPEM, err
}

func detectNonLoopbackIPv4() string {
	isUsable := func(ip net.IP) bool {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			return false
		}
		// Skip RFC 2544 benchmarking / TUN fake-ip range (198.18.0.0/15) used by Clash/Surge/etc.
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return false
		}
		return true
	}
	for _, target := range []string{"192.0.2.1:80", "8.8.8.8:80", "10.0.0.1:80", "172.16.0.1:80"} {
		c, err := net.DialTimeout("udp4", target, 200*time.Millisecond)
		if err != nil {
			continue
		}
		addr := c.LocalAddr().(*net.UDPAddr)
		_ = c.Close()
		if isUsable(addr.IP) {
			return addr.IP.To4().String()
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && isUsable(ipn.IP) {
				return ipn.IP.To4().String()
			}
		}
	}
	return ""
}

func reserveFreeLoopbackAddr() (string, error) {
	p, err := reserveFreePortInt()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("127.0.0.1:%d", p), nil
}

func reserveFreePortInt() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	return strconv.Atoi(pStr)
}

func allocateFreePorts(count int) ([]int, error) {
	ports := make([]int, 0, count)
	for p := 22000; p < 60000 && len(ports) < count; p++ {
		addr := fmt.Sprintf("127.0.0.1:%d", p)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			_ = ln.Close()
			continue
		}
		_ = pc.Close()
		_ = ln.Close()
		ports = append(ports, p)
	}
	if len(ports) < count {
		return nil, fmt.Errorf("could only allocate %d/%d free TCP+UDP ports", len(ports), count)
	}
	return ports, nil
}

func waitTCP(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}

func fetchBytes(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("GET %s status %d", url, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func writeJSONFile(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func raiseNoFileLimit(target uint64) (uint64, uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, 0
	}
	if rl.Cur < target {
		want := target
		if want > rl.Max {
			want = rl.Max
		}
		if want > rl.Cur {
			next := rl
			next.Cur = want
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &next)
			_ = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl)
		}
	}
	return uint64(rl.Cur), uint64(rl.Max)
}

func readProcRSSKiB(pid int) (rssKiB, hwmKiB int64) {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						rssKiB, _ = strconv.ParseInt(fields[1], 10, 64)
					}
				} else if strings.HasPrefix(line, "VmHWM:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						hwmKiB, _ = strconv.ParseInt(fields[1], 10, 64)
					}
				}
			}
			return rssKiB, hwmKiB
		}
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err == nil {
		rssKiB, _ = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	}
	return rssKiB, rssKiB
}

func readProcFDCount(pid int) int {
	if runtime.GOOS != "linux" {
		return -1
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return -1
	}
	return len(entries)
}

func findChildPIDs(ppid int) []int {
	if runtime.GOOS == "linux" {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return nil
		}
		var out []int
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
			if err != nil {
				continue
			}
			s := string(data)
			rp := strings.LastIndexByte(s, ')')
			if rp < 0 || rp+2 >= len(s) {
				continue
			}
			fields := strings.Fields(s[rp+2:])
			if len(fields) >= 2 {
				if p, err := strconv.Atoi(fields[1]); err == nil && p == ppid {
					out = append(out, pid)
				}
			}
		}
		sort.Ints(out)
		return out
	}
	out, err := exec.Command("pgrep", "-P", strconv.Itoa(ppid)).Output()
	if err != nil {
		return nil
	}
	var res []int
	for _, line := range strings.Split(string(out), "\n") {
		if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
			res = append(res, pid)
		}
	}
	sort.Ints(res)
	return res
}

func measureDBFootprint(dataDir string) int64 {
	var total int64
	for _, name := range []string{"gitgw.db", "gitgw.db-wal", "gitgw.db-shm"} {
		if fi, err := os.Stat(filepath.Join(dataDir, name)); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func percentile(durs []time.Duration, p float64) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), durs...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx].Round(time.Millisecond)
}

func fmtThroughput(bytes int64, d time.Duration) string {
	if d <= 0 || bytes <= 0 {
		return "-"
	}
	mbps := float64(bytes) / (1024 * 1024) / d.Seconds()
	mbits := float64(bytes) * 8 / 1e6 / d.Seconds()
	return fmt.Sprintf("%.1f MiB/s (%.0f Mbit/s)", mbps, mbits)
}

func fmtBytes(n int) string {
	if n >= 1024*1024 {
		return fmt.Sprintf("%.2f MiB", float64(n)/(1024*1024))
	}
	return fmt.Sprintf("%.1f KiB", float64(n)/1024)
}

func passFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func appendErrNote(note, firstErr string) string {
	if firstErr == "" {
		return note
	}
	return note + " | 首错: " + firstErr
}

func fmtFD(fd int) string {
	if fd < 0 {
		return "N/A"
	}
	return strconv.Itoa(fd)
}

func renderMarkdownReport(
	prof benchProfile,
	base, post procSnapshot,
	gwPeakKiB int64, gwPeakFD int,
	ssPeakTotalKiB int64, ssPeakMaxWorkerFD int,
	results []scenarioResult,
	stats model.DashboardStats,
	expectedTotal, expectedAllowed, expectedBlocked int64,
	flushDur time.Duration,
	dbSizeBytes, evilHits int64,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# GitGateway + Shadowsocks 压测报告（%s）\n\n", prof.name)
	fmt.Fprintf(&b, "- 压测时间：%s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- 硬件环境：%s/%s，%d vCPU\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	fmt.Fprintf(&b, "- 压测配置：SS 端口=%d，SS Worker=%d（实测 %d），sslocal=%d，MaxInspectBytes=%d MiB\n\n",
		prof.ssPorts, prof.ssWorkers, base.ssWorkerCount, prof.ssClients, prof.maxInspectBytes/(1024*1024))

	fmt.Fprintf(&b, "## 1. 场景结果总览\n\n")
	fmt.Fprintf(&b, "| 编号 | 场景 | 成功/总数 | 耗时 | 吞吐 | p50 | p95 | p99 | 状态 | 备注 |\n")
	fmt.Fprintf(&b, "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, r := range results {
		fmt.Fprintf(&b, "| %s | %s | %d/%d | %v | %s | %v | %v | %v | %s | %s |\n",
			r.ID, r.Name, r.OK, r.Total, r.Duration.Round(time.Millisecond),
			r.Throughput, r.P50, r.P95, r.P99, r.Status, r.Note)
	}

	fmt.Fprintf(&b, "\n## 2. 资源占用与泄漏检查\n\n")
	fmt.Fprintf(&b, "| 指标 | 空载基线 | 压测峰值 | 结束静置 2s 后 |\n")
	fmt.Fprintf(&b, "| :--- | :--- | :--- | :--- |\n")
	fmt.Fprintf(&b, "| gitgw 内存 RSS | %.1f MiB | %.1f MiB | %.1f MiB |\n",
		float64(base.gwRSSKiB)/1024, float64(gwPeakKiB)/1024, float64(post.gwRSSKiB)/1024)
	if runtime.GOOS != "linux" {
		gwPeakFD = -1
		ssPeakMaxWorkerFD = -1
	}
	fmt.Fprintf(&b, "| gitgw 打开 FD | %s | %s | %s |\n", fmtFD(base.gwFD), fmtFD(gwPeakFD), fmtFD(post.gwFD))
	fmt.Fprintf(&b, "| sslink 全部 Worker 总 RSS | %.1f MiB | %.1f MiB | %.1f MiB |\n",
		float64(base.ssTotalRSSKiB)/1024, float64(ssPeakTotalKiB)/1024, float64(post.ssTotalRSSKiB)/1024)
	fmt.Fprintf(&b, "| sslink 单 Worker 最大 FD | %s | %s | %s |\n", fmtFD(base.ssMaxFD), fmtFD(ssPeakMaxWorkerFD), fmtFD(post.ssMaxFD))

	auditStatus := "PASS"
	if stats.TotalPushes != expectedTotal || stats.BlockedPushes != expectedBlocked || evilHits != 0 {
		auditStatus = "FAIL"
	}
	fmt.Fprintf(&b, "\n## 3. 审计完整性与安全校验（%s）\n\n", auditStatus)
	fmt.Fprintf(&b, "- 预期审计总数：%d（放行 %d + 阻断 %d）\n", expectedTotal, expectedAllowed, expectedBlocked)
	fmt.Fprintf(&b, "- 实际 SQLite 入库：%d（其中阻断 %d，缺失 %d）\n", stats.TotalPushes, stats.BlockedPushes, expectedTotal-stats.TotalPushes)
	fmt.Fprintf(&b, "- 异步落库追平耗时：%v\n", flushDur.Round(time.Millisecond))
	fmt.Fprintf(&b, "- SQLite 数据库总占用（含 WAL/SHM）：%.2f MiB\n", float64(dbSizeBytes)/(1024*1024))
	fmt.Fprintf(&b, "- 私服上游实际命中次数：%d（必须为 0）\n", evilHits)
	return b.String()
}
