package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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

func TestShadowsocksGitGatewayAllowedPushAndCloneE2E(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	ssRoot := filepath.Join("..", "..", "shadowsocks-python")
	if _, err := os.Stat(filepath.Join(ssRoot, "shadowsocks", "server.py")); err != nil {
		t.Skipf("shadowsocks-python not found at %s", ssRoot)
	}
	ssRootAbs, err := filepath.Abs(ssRoot)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()

	// 1. Real Smart HTTP Git upstream server (simulates public SaaS github.com allowed & audited).
	repoRoot := filepath.Join(tmp, "upstream-repos")
	bareRepo := filepath.Join(repoRoot, "org", "oss-app.git")
	initBareRepo(t, bareRepo)
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatalf("git --exec-path: %v", err)
	}
	gitBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	upGit := httptest.NewTLSServer(&cgi.Handler{
		Path: gitBackend,
		Dir:  repoRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + repoRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER=zhangsan-gh",
		},
	})
	defer upGit.Close()
	upAddr := upGit.Listener.Addr().String()

	// 2. Start GitGateway in TrustedProxyMode, registering mock-github.test in KNOWN_SAAS_HOST
	//    and routing mock-github.test:443 to local upGit via DialContext.
	gwDataDir := filepath.Join(tmp, "gw-data")
	cfg := &config.Config{
		ProxyAddr:                  "127.0.0.1:0",
		SSHAddr:                    "127.0.0.1:0",
		AdminAddr:                  "127.0.0.1:0",
		PublicHost:                 "127.0.0.1",
		DataDir:                    gwDataDir,
		WebDistDir:                 filepath.Join(tmp, "empty-web"),
		CorpDomains:                []string{"corp.com"},
		MaxInspectBytes:            32 * 1024 * 1024,
		UpstreamInsecureSkipVerify: true,
		TrustedProxyMode:           true,
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.CreateWhitelist(model.WhitelistEntry{
		EntryType:   model.WhitelistKnownSaaSHost,
		Value:       "mock-github.test",
		Description: "Mock GitHub for SS E2E",
	}); err != nil {
		t.Fatal(err)
	}

	caMgr, err := ca.LoadOrCreate(cfg.CertsDir())
	if err != nil {
		t.Fatal(err)
	}
	pipe := audit.NewPipeline(st, dlp.NewEngine(cfg.CorpDomains))

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer adminLn.Close()

	proxySrv := &http.Server{
		Handler: proxy.NewServerWithOptions(proxy.Options{
			CA:               caMgr,
			Store:            st,
			Pipeline:         pipe,
			MaxInspectBytes:  cfg.MaxInspectBytes,
			UpstreamInsecure: true,
			ListenAddr:       proxyLn.Addr().String(),
			TrustedProxyMode: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if strings.EqualFold(addr, "mock-github.test:443") {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, upAddr)
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
			},
		}),
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer proxySrv.Close()

	adminSrv := &http.Server{Handler: api.NewServer(cfg, st, caMgr, pipe)}
	go func() { _ = adminSrv.Serve(adminLn) }()
	defer adminSrv.Close()

	bundlePath := filepath.Join(tmp, "ca-bundle.crt")
	if err := os.WriteFile(bundlePath, caMgr.BuildMergedCABundle(), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Start real ssserver & sslocal.
	ssPort := freeLoopbackPort(t)
	ssLocalPort := freeLoopbackPort(t)
	srvCfgPath := filepath.Join(tmp, "ss-server.json")
	srvCfg, _ := json.Marshal(map[string]any{
		"server":  "127.0.0.1",
		"method":  "aes-256-gcm",
		"timeout": 120,
		"port_password": map[string]string{
			fmt.Sprintf("%d", ssPort): "ss-e2e-pass",
		},
		"port_users": map[string]string{
			fmt.Sprintf("%d", ssPort): "zhangsan",
		},
		"gitgateway": map[string]any{
			"proxy":       proxyLn.Addr().String(),
			"node_id":     "ss-e2e",
			"https_hosts": []string{"mock-github.test"},
		},
	})
	if err := os.WriteFile(srvCfgPath, srvCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	locCfgPath := filepath.Join(tmp, "ss-local.json")
	locCfg, _ := json.Marshal(map[string]any{
		"server":        "127.0.0.1",
		"server_port":   ssPort,
		"local_address": "127.0.0.1",
		"local_port":    ssLocalPort,
		"password":      "ss-e2e-pass",
		"method":        "aes-256-gcm",
		"timeout":       120,
	})
	if err := os.WriteFile(locCfgPath, locCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	pyEnv := append(os.Environ(), "PYTHONPATH="+ssRootAbs)
	ssSrv := exec.Command("python3", filepath.Join(ssRootAbs, "shadowsocks", "server.py"), "-c", srvCfgPath)
	ssSrv.Env = pyEnv
	if err := ssSrv.Start(); err != nil {
		t.Fatalf("start ssserver: %v", err)
	}
	defer func() { _ = ssSrv.Process.Kill(); _, _ = ssSrv.Process.Wait() }()

	ssLoc := exec.Command("python3", filepath.Join(ssRootAbs, "shadowsocks", "local.py"), "-c", locCfgPath)
	ssLoc.Env = pyEnv
	if err := ssLoc.Start(); err != nil {
		t.Fatalf("start sslocal: %v", err)
	}
	defer func() { _ = ssLoc.Process.Kill(); _, _ = ssLoc.Process.Wait() }()

	waitTCPReady(t, fmt.Sprintf("127.0.0.1:%d", ssPort))
	waitTCPReady(t, fmt.Sprintf("127.0.0.1:%d", ssLocalPort))

	// 4. Real git push via sslocal -> ssserver -> GitGateway -> upGit (allowed & audited!).
	workDir := filepath.Join(tmp, "work-oss")
	runGitEnv(t, workDir, nil, "init", "-b", "main")
	appV1 := "package main\nfunc main() { println(\"oss-v1\") }\n"
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte(appV1), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, workDir, corpAuthorEnv("Zhang San", "zhangsan@corp.com"), "add", ".")
	runGitEnv(t, workDir, corpAuthorEnv("Zhang San", "zhangsan@corp.com"), "commit", "-m", "oss v1 commit")

	ssProxyEnv := append(os.Environ(),
		fmt.Sprintf("ALL_PROXY=socks5h://127.0.0.1:%d", ssLocalPort),
		"GIT_SSL_CAINFO="+bundlePath,
		"GIT_TERMINAL_PROMPT=0",
	)
	remoteURL := "https://mock-github.test/org/oss-app.git"
	runGitEnv(t, workDir, ssProxyEnv, "push", remoteURL, "main")

	// Verify upstream bare repo received the commit.
	logOut := runGitEnv(t, bareRepo, nil, "log", "--oneline", "-n", "1")
	if !strings.Contains(logOut, "oss v1 commit") {
		t.Fatalf("expected upstream bare repo to receive commit, got: %q", logOut)
	}

	// Verify GitGateway asynchronously recorded the allowed push with SS identity.
	deadline := time.Now().Add(4 * time.Second)
	var found bool
	for time.Now().Before(deadline) {
		items, total, err := st.ListAudits(model.ProtocolHTTPS, "", "", 10, 0)
		if err != nil {
			t.Fatalf("ListAudits: %v", err)
		}
		if total >= 1 {
			ev := items[0]
			if ev.Employee != "zhangsan" || ev.DeviceID != fmt.Sprintf("ss-e2e/%d", ssPort) || ev.TargetHost != "mock-github.test" || ev.Blocked {
				t.Fatalf("unexpected allowed SS push audit metadata: %+v", ev)
			}
			detail, err := st.GetAuditDetail(ev.ID)
			if err != nil {
				t.Fatalf("GetAuditDetail: %v", err)
			}
			if len(detail.Files) == 0 || detail.Files[0].Path != "app.go" {
				t.Fatalf("expected unpacked file app.go in audit detail, got %+v", detail.Files)
			}
			found = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !found {
		t.Fatalf("timed out waiting for allowed SS push audit record")
	}

	// 5. Real git clone & git fetch via sslocal -> ssserver -> GitGateway -> upGit.
	cloneDir := filepath.Join(tmp, "cloned-oss")
	runGitEnv(t, tmp, ssProxyEnv, "clone", remoteURL, cloneDir)
	clonedBytes, err := os.ReadFile(filepath.Join(cloneDir, "app.go"))
	if err != nil || string(clonedBytes) != appV1 {
		t.Fatalf("cloned app.go mismatch: got %q (%v), want %q", string(clonedBytes), err, appV1)
	}

	// Push v2 and fetch in cloned repo to verify incremental fetch integrity.
	appV2 := appV1 + "// v2\n"
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte(appV2), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, workDir, corpAuthorEnv("Zhang San", "zhangsan@corp.com"), "add", "app.go")
	runGitEnv(t, workDir, corpAuthorEnv("Zhang San", "zhangsan@corp.com"), "commit", "-m", "oss v2 commit")
	runGitEnv(t, workDir, ssProxyEnv, "push", remoteURL, "main")

	runGitEnv(t, cloneDir, ssProxyEnv, "fetch", "origin", "main")
	runGitEnv(t, cloneDir, nil, "reset", "--hard", "origin/main")
	fetchedBytes, err := os.ReadFile(filepath.Join(cloneDir, "app.go"))
	if err != nil || string(fetchedBytes) != appV2 {
		t.Fatalf("fetched app.go mismatch: got %q (%v), want %q", string(fetchedBytes), err, appV2)
	}
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitTCPReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("TCP endpoint %s did not become ready in time", addr)
}
