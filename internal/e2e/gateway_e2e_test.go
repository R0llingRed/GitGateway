package e2e

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gitgateway/internal/agent"
	"gitgateway/internal/api"
	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/proxy"
	"gitgateway/internal/sshbastion"
	"gitgateway/internal/store"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestGitGatewayEndToEnd(t *testing.T) {
	tmp := t.TempDir()

	// 1. Build Tier-B client binaries (gitgw-ssh & gitgw-git) for real git CLI execution.
	sshHelperBin := filepath.Join(tmp, "gitgw-ssh")
	if out, err := exec.Command("go", "build", "-o", sshHelperBin, "../../cmd/gitgw-ssh").CombinedOutput(); err != nil {
		t.Fatalf("build gitgw-ssh failed: %v\n%s", err, string(out))
	}
	gitHelperBin := filepath.Join(tmp, "gitgw-git")
	if out, err := exec.Command("go", "build", "-o", gitHelperBin, "../../cmd/gitgw-git").CombinedOutput(); err != nil {
		t.Fatalf("build gitgw-git failed: %v\n%s", err, string(out))
	}

	// 2. Start upstream Smart HTTP TLS Git servers:
	//    - upHTTP simulates a known public Git SaaS (transparent audit)
	//    - personalHTTP simulates an unauthorized personal self-hosted GitLab on a custom port (blocked!)
	httpRepoRoot := filepath.Join(tmp, "upstream-http-repos")
	initBareRepo(t, filepath.Join(httpRepoRoot, "alice", "leak-http.git"))
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatalf("git --exec-path: %v", err)
	}
	gitBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")

	upHTTP := httptest.NewTLSServer(&cgi.Handler{
		Path: gitBackend,
		Dir:  httpRepoRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + httpRepoRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER=alice-ext",
		},
	})
	defer upHTTP.Close()

	personalHTTPRoot := filepath.Join(tmp, "personal-http-repos")
	personalHTTPBare := filepath.Join(personalHTTPRoot, "dev", "https-leak.git")
	initBareRepo(t, personalHTTPBare)
	personalHTTP := httptest.NewTLSServer(&cgi.Handler{
		Path: gitBackend,
		Dir:  personalHTTPRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + personalHTTPRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	})
	defer personalHTTP.Close()

	// 3. Start upstream SSH Git servers:
	//    - upSSHAddr simulates a known public Git SaaS (transparent audit)
	//    - personalSSHAddr simulates a personal self-hosted GitLab on a custom SSH port (blocked for git push, allowed for normal SSH)
	sshRepoRoot := filepath.Join(tmp, "upstream-ssh-repos")
	initBareRepo(t, filepath.Join(sshRepoRoot, "alice", "leak-ssh.git"))
	clientKeyPath, clientPubKey := generateTestClientKey(t, filepath.Join(tmp, "id_ed25519"))
	// Also spin up an in-memory SSH agent socket holding a DIFFERENT key for Scenario 2 SSH_AUTH_SOCK verification
	agentSockPath, agentPubKey, closeAgentSock := startInMemorySSHAgent(t)
	defer closeAgentSock()

	upSSHAddr, closeUpSSH := startUpstreamSSHGitServer(t, sshRepoRoot, agentPubKey, nil)
	defer closeUpSSH()

	personalSSHRoot := filepath.Join(tmp, "personal-ssh-repos")
	personalSSHBare := filepath.Join(personalSSHRoot, "dev", "secret-proj.git")
	initBareRepo(t, personalSSHBare)
	var personalSSHHits atomic.Int64
	personalSSHAddr, closePersonalSSH := startUpstreamSSHGitServer(t, personalSSHRoot, clientPubKey, &personalSSHHits)
	defer closePersonalSSH()

	// 4. Start GitGateway (Proxy + SSH Bastion + Admin API).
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
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Register mock public SaaS host:ports so Scenarios 1-3 run in transparent audit mode,
	// while personalHTTP and personalSSHAddr remain unapproved custom-port self-hosted servers!
	upHTTPParsed, _ := url.Parse(upHTTP.URL)
	if _, err := st.CreateWhitelist(model.WhitelistEntry{
		EntryType:   model.WhitelistKnownSaaSHost,
		Value:       upHTTPParsed.Host,
		Description: "Mock Public GitHub HTTPS",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateWhitelist(model.WhitelistEntry{
		EntryType:   model.WhitelistKnownSaaSHost,
		Value:       upSSHAddr,
		Description: "Mock Public GitHub SSH",
	}); err != nil {
		t.Fatal(err)
	}

	caMgr, err := ca.LoadOrCreate(cfg.CertsDir())
	if err != nil {
		t.Fatalf("ca.LoadOrCreate: %v", err)
	}
	eng := dlp.NewEngine(cfg.CorpDomains)
	pipe := audit.NewPipeline(st, eng)

	proxyLn, err := net.Listen("tcp", cfg.ProxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	sshLn, err := net.Listen("tcp", cfg.SSHAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	adminLn, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer adminLn.Close()

	proxySrv := &http.Server{Handler: proxy.NewServer(caMgr, st, pipe, cfg.MaxInspectBytes, true, proxyLn.Addr().String())}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer proxySrv.Close()

	sshSrv, err := sshbastion.NewServer(cfg.CertsDir(), st, pipe, cfg.MaxInspectBytes, "")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	adminSrv := &http.Server{Handler: api.NewServer(cfg, st, caMgr, pipe)}
	go func() { _ = adminSrv.Serve(adminLn) }()
	defer adminSrv.Close()

	adminBase := "http://" + adminLn.Addr().String()
	proxyURL := "http://alice:gwpass@" + proxyLn.Addr().String()

	// Download merged ca-bundle.crt from Enrollment API.
	bundleResp, err := http.Get(adminBase + "/api/v1/enroll/ca-bundle.crt")
	if err != nil {
		t.Fatalf("download ca-bundle.crt: %v", err)
	}
	bundleBytes, _ := io.ReadAll(bundleResp.Body)
	_ = bundleResp.Body.Close()
	bundlePath := filepath.Join(tmp, "ca-bundle.crt")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// =========================================================================
	// Scenario 1: HTTPS MITM Git Push (Secrets + Corp Email + Incremental Push)
	// =========================================================================
	localHTTPRepo := filepath.Join(tmp, "work-http")
	runGitEnv(t, localHTTPRepo, nil, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(localHTTPRepo, ".env"), []byte("DB_PASSWORD='super_secret_password_123'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseGo := strings.Repeat("package billing\nfunc Compute() int { return 42 }\n", 15)
	if err := os.WriteFile(filepath.Join(localHTTPRepo, "billing.go"), []byte(baseGo), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, localHTTPRepo, corpAuthorEnv("Alice", "alice@corp.com"), "add", ".")
	runGitEnv(t, localHTTPRepo, corpAuthorEnv("Alice", "alice@corp.com"), "commit", "-m", "initial leak")

	pushEnv := append(os.Environ(),
		"HTTPS_PROXY="+proxyURL,
		"GIT_SSL_CAINFO="+bundlePath,
		"GIT_TERMINAL_PROMPT=0",
	)
	remoteHTTPURL := upHTTP.URL + "/alice/leak-http.git"
	runGitEnv(t, localHTTPRepo, pushEnv,
		"-c", "http.extraHeader=X-GitGW-Device: WIN11-DEV-09/alice",
		"push", remoteHTTPURL, "main",
	)

	// 2nd incremental commit (thin-pack delta!) adding AWS key
	if err := os.WriteFile(filepath.Join(localHTTPRepo, "billing.go"), []byte(baseGo+"\nconst awsKey = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, localHTTPRepo, corpAuthorEnv("Alice", "alice@corp.com"), "add", "billing.go")
	runGitEnv(t, localHTTPRepo, corpAuthorEnv("Alice", "alice@corp.com"), "commit", "-m", "add aws key")
	runGitEnv(t, localHTTPRepo, pushEnv,
		"-c", "http.extraHeader=X-GitGW-Device: WIN11-DEV-09/alice",
		"push", remoteHTTPURL, "main",
	)

	// =========================================================================
	// Scenario 2: SSH Git Bastion + Agent Forwarding + Repo Commit Fingerprint
	// =========================================================================
	localSSHRepo := filepath.Join(tmp, "work-ssh")
	runGitEnv(t, localSSHRepo, nil, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(localSSHRepo, "core_algo.go"), []byte("package core\nconst InternalSecret = \"CONFIDENTIAL\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, localSSHRepo, corpAuthorEnv("Bob", "bob@corp.com"), "add", ".")
	runGitEnv(t, localSSHRepo, corpAuthorEnv("Bob", "bob@corp.com"), "commit", "-m", "internal root commit")
	rootSHA := strings.TrimSpace(runGitEnv(t, localSSHRepo, nil, "rev-parse", "HEAD"))

	fpBody, _ := json.Marshal(map[string]string{
		"repo_name":   "core-algo-internal",
		"commit_hash": rootSHA,
		"description": "Core proprietary algorithm repo",
	})
	fpResp, err := http.Post(adminBase+"/api/v1/fingerprints", "application/json", bytes.NewReader(fpBody))
	if err != nil || fpResp.StatusCode >= 300 {
		t.Fatalf("register fingerprint failed: %v", err)
	}
	_ = fpResp.Body.Close()

	if err := os.WriteFile(filepath.Join(localSSHRepo, "readme.txt"), []byte("external copy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, localSSHRepo, corpAuthorEnv("Bob", "bob@corp.com"), "add", ".")
	runGitEnv(t, localSSHRepo, corpAuthorEnv("Bob", "bob@corp.com"), "commit", "-m", "prepare external push")

	// Use SSH_AUTH_SOCK (no -i flag, private key only in memory agent) + space in GITGW_DEVICE!
	sshCmd := fmt.Sprintf("%s --gateway %s", sshHelperBin, sshLn.Addr().String())
	sshEnv := append(os.Environ(),
		"GIT_SSH_VARIANT=ssh",
		"GIT_SSH_COMMAND="+sshCmd,
		"GITGW_DEVICE=MAC-DEV-02/John Doe",
		"SSH_AUTH_SOCK="+agentSockPath,
	)
	runGitEnv(t, localSSHRepo, sshEnv, "push", fmt.Sprintf("ssh://git@%s/alice/leak-ssh.git", upSSHAddr), "main")

	// =========================================================================
	// Scenario 3: Git LFS Upload & SSH-over-443 Tunnel Evasion Detection
	// =========================================================================
	lfsReqBody := `{"operation":"upload","objects":[{"oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":62914560}]}`
	curlCmd := exec.Command("curl", "-sS",
		"--proxy", proxyURL,
		"--cacert", bundlePath,
		"-H", "X-GitGW-Device: LINUX-PC/charlie",
		"-H", "Content-Type: application/vnd.git-lfs+json",
		"-X", "POST",
		"-d", lfsReqBody,
		upHTTP.URL+"/alice/model-weights.git/info/lfs/objects/batch",
	)
	if out, err := curlCmd.CombinedOutput(); err != nil {
		t.Fatalf("LFS curl failed: %v\n%s", err, string(out))
	}

	rawConn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-GitGW-Device: EVADER-PC/eve\r\n\r\n", upSSHAddr, upSSHAddr)
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected 200 Connection Established, got %q (%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = rawConn.Write([]byte("SSH-2.0-OpenSSH_EvasionProbe\r\n"))
	_ = rawConn.Close()

	// =========================================================================
	// Scenario 4A: Personal Self-Hosted GitLab on Custom SSH Port + ~/.ssh/config Alias
	//              -> Forensic Honeypot Block (0 commits pushed, full evidence unpacked)
	// =========================================================================
	pSSHHost, pSSHPort, _ := net.SplitHostPort(personalSSHAddr)
	sshCfgFile := filepath.Join(tmp, "user_ssh_config")
	sshCfgContent := fmt.Sprintf("Host my-private-gitlab\n  HostName %s\n  Port %s\n  User git\n  IdentityFile %s\n  StrictHostKeyChecking no\n", pSSHHost, pSSHPort, clientKeyPath)
	if err := os.WriteFile(sshCfgFile, []byte(sshCfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	personalWorkSSH := filepath.Join(tmp, "work-personal-ssh")
	runGitEnv(t, personalWorkSSH, nil, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(personalWorkSSH, "private_gitlab_leak.py"), []byte("SECRET_ALGO = 'personal-gitlab-ssh-leak'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, personalWorkSSH, corpAuthorEnv("Dave", "dave@corp.com"), "add", ".")
	runGitEnv(t, personalWorkSSH, corpAuthorEnv("Dave", "dave@corp.com"), "commit", "-m", "push to custom-port personal gitlab")

	blockSSHCmd := fmt.Sprintf("%s --gateway %s -F %s", sshHelperBin, sshLn.Addr().String(), sshCfgFile)
	blockSSHEnv := append(os.Environ(),
		"GIT_SSH_VARIANT=ssh",
		"GIT_SSH_COMMAND="+blockSSHCmd,
		"GITGW_DEVICE=WIN11-DEV-12/dave",
		"SSH_AUTH_SOCK=",
	)
	outSSHBlock, errSSHBlock := runGitEnvAllowErr(t, personalWorkSSH, blockSSHEnv, "push", "my-private-gitlab:dev/secret-proj.git", "main")
	if errSSHBlock == nil {
		t.Fatalf("expected push to personal custom-port SSH GitLab to be BLOCKED, but it succeeded:\n%s", outSSHBlock)
	}
	if !strings.Contains(outSSHBlock, "GitGateway 安全阻断") {
		t.Fatalf("expected [GitGateway 安全阻断] message in SSH push output, got:\n%s", outSSHBlock)
	}
	// Verify personal SSH bare repo received ZERO commits!
	if revList := strings.TrimSpace(runGitEnv(t, personalSSHBare, nil, "rev-list", "--all")); revList != "" {
		t.Fatalf("expected 0 commits in personal SSH bare repo after block, got: %s", revList)
	}

	// =========================================================================
	// Scenario 4B: Normal Non-Git SSH on Custom Port Bypasses Gateway Directly
	// =========================================================================
	normalSSHCmd := exec.Command(sshHelperBin,
		"--gateway", sshLn.Addr().String(),
		"-p", pSSHPort,
		"-i", clientKeyPath,
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"git@"+pSSHHost,
		"echo normal-devops-ssh-ok",
	)
	normalOut, err := normalSSHCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("expected normal non-Git SSH on custom port to pass directly, failed: %v\n%s", err, string(normalOut))
	}
	if !strings.Contains(string(normalOut), "normal-devops-ssh-ok") {
		t.Fatalf("unexpected normal SSH output: %s", string(normalOut))
	}

	// =========================================================================
	// Scenario 4C: gitgw-git Shim Defeats `-c http.proxy=""` & `NO_PROXY=*` Bypass
	//              Against Custom-Port Self-Hosted HTTPS GitLab
	// =========================================================================
	personalWorkHTTP := filepath.Join(tmp, "work-personal-http")
	runGitEnv(t, personalWorkHTTP, nil, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(personalWorkHTTP, "selfhosted_leak.go"), []byte("package leak\nconst Token = \"ghp_BypassAttempt123456\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, personalWorkHTTP, corpAuthorEnv("Eve", "eve@corp.com"), "add", ".")
	runGitEnv(t, personalWorkHTTP, corpAuthorEnv("Eve", "eve@corp.com"), "commit", "-m", "bypass attempt to personal https gitlab")

	shimEnv := append(os.Environ(),
		"GITGW_PROXY_URL="+proxyURL,
		"GITGW_SSH_SERVER="+sshLn.Addr().String(),
		"GITGW_CA_BUNDLE="+bundlePath,
		"GITGW_SSH_BIN="+sshHelperBin,
		"GITGW_DEVICE=MAC-EVADER-05/eve",
		"NO_PROXY=*",
		"GIT_TERMINAL_PROMPT=0",
	)
	shimCmd := exec.Command(gitHelperBin,
		"-c", "http.proxy=",
		"-c", "http.sslVerify=false",
		"push", personalHTTP.URL+"/dev/https-leak.git", "main",
	)
	shimCmd.Dir = personalWorkHTTP
	shimCmd.Env = shimEnv
	shimOut, shimErr := shimCmd.CombinedOutput()
	if shimErr == nil {
		t.Fatalf("expected gitgw-git bypass attempt to personal HTTPS GitLab to be BLOCKED, but succeeded:\n%s", string(shimOut))
	}
	if !strings.Contains(string(shimOut), "GitGateway 安全阻断") {
		t.Fatalf("expected [GitGateway 安全阻断] in gitgw-git output, got:\n%s", string(shimOut))
	}
	if revList := strings.TrimSpace(runGitEnv(t, personalHTTPBare, nil, "rev-list", "--all")); revList != "" {
		t.Fatalf("expected 0 commits in personal HTTPS bare repo after block, got: %s", revList)
	}

	// 4C-2: URL-level http.<url>.proxy= in global gitconfig must ALSO be overridden & blocked!
	urlGlobalCfg := filepath.Join(tmp, "url_override.gitconfig")
	urlGlobalContent := fmt.Sprintf("[http %q]\n\tproxy =\n", personalHTTP.URL)
	if err := os.WriteFile(urlGlobalCfg, []byte(urlGlobalContent), 0o644); err != nil {
		t.Fatal(err)
	}
	urlBypassCmd := exec.Command(gitHelperBin, "push", personalHTTP.URL+"/dev/https-leak.git", "main")
	urlBypassCmd.Dir = personalWorkHTTP
	urlBypassCmd.Env = append(shimEnv, "GIT_CONFIG_GLOBAL="+urlGlobalCfg)
	urlBypassOut, urlBypassErr := urlBypassCmd.CombinedOutput()
	if urlBypassErr == nil {
		t.Fatalf("expected URL-level http.<url>.proxy bypass to be BLOCKED, but succeeded:\n%s", string(urlBypassOut))
	}
	if !strings.Contains(string(urlBypassOut), "GitGateway 安全阻断") {
		t.Fatalf("expected [GitGateway 安全阻断] on URL-level proxy bypass, got:\n%s", string(urlBypassOut))
	}
	if revList := strings.TrimSpace(runGitEnv(t, personalHTTPBare, nil, "rev-list", "--all")); revList != "" {
		t.Fatalf("expected 0 commits after URL-level proxy bypass attempt, got: %s", revList)
	}

	// =========================================================================
	// Scenario 4E: Git LFS Blocking on Plain HTTP, Direct Object PUT, and SSH git-lfs-authenticate
	//              (personal servers must receive ZERO connections!)
	// =========================================================================
	var plainLFSHits atomic.Int64
	plainPersonalHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainLFSHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainPersonalHTTP.Close()

	// Plain HTTP LFS batch upload -> 403 before upstream dial
	plainLFSResp, err := exec.Command("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"--proxy", proxyURL, "-X", "POST",
		"-H", "Content-Type: application/vnd.git-lfs+json",
		"-d", `{"operation":"upload","objects":[{"oid":"bbbb","size":1024}]}`,
		plainPersonalHTTP.URL+"/dev/repo.git/info/lfs/objects/batch",
	).Output()
	if err != nil || strings.TrimSpace(string(plainLFSResp)) != "403" {
		t.Fatalf("expected 403 for blocked plain HTTP LFS batch upload, got %q (%v)", string(plainLFSResp), err)
	}
	// Direct LFS object PUT -> 403 before upstream dial
	putLFSResp, err := exec.Command("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"--proxy", proxyURL, "-X", "PUT",
		"-d", "binary-lfs-object-payload",
		plainPersonalHTTP.URL+"/dev/repo.git/info/lfs/objects/bbbb",
	).Output()
	if err != nil || strings.TrimSpace(string(putLFSResp)) != "403" {
		t.Fatalf("expected 403 for blocked direct LFS PUT, got %q (%v)", string(putLFSResp), err)
	}
	if plainLFSHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits on blocked plain HTTP LFS server, got %d", plainLFSHits.Load())
	}

	// SSH git-lfs-authenticate ... upload -> rejected before dialing personalSSHAddr!
	hitsBeforeLFS := personalSSHHits.Load()
	lfsAuthCmd := exec.Command(sshHelperBin,
		"--gateway", sshLn.Addr().String(),
		"-p", pSSHPort,
		"-i", clientKeyPath,
		"git@"+pSSHHost,
		"git-lfs-authenticate", "dev/secret-proj.git", "upload",
	)
	if out, err := lfsAuthCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected SSH git-lfs-authenticate upload to be blocked, succeeded:\n%s", string(out))
	} else if !strings.Contains(string(out), "GitGateway 安全阻断") {
		t.Fatalf("expected [GitGateway 安全阻断] on SSH git-lfs-authenticate, got:\n%s", string(out))
	}
	if personalSSHHits.Load() != hitsBeforeLFS {
		t.Fatalf("expected personal SSH server to receive 0 connections during blocked git-lfs-authenticate")
	}

	// =========================================================================
	// Scenario 4D: gitgw-agent Sandboxed Config Tamper Self-Healing & Heartbeat
	// =========================================================================
	sandboxGitConfig := filepath.Join(tmp, "sandbox.gitconfig")
	if err := os.WriteFile(sandboxGitConfig, []byte("[http]\n\tproxy = \"\"\n[core]\n\tsshCommand = ssh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	agDaemon, err := agent.NewDaemon(agent.Config{
		AdminURL:               adminBase,
		ProxyURL:               "http://" + proxyLn.Addr().String(),
		SSHServerAddr:          sshLn.Addr().String(),
		AgentDir:               filepath.Join(tmp, "agent-state"),
		MonitoredGitConfigPath: sandboxGitConfig,
		GitShimPath:            gitHelperBin,
		SSHShimPath:            sshHelperBin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := agDaemon.SyncCABundle(); err != nil {
		t.Fatalf("agent SyncCABundle: %v", err)
	}
	if err := agDaemon.EnforceGitConfig(); err != nil {
		t.Fatalf("agent EnforceGitConfig: %v", err)
	}
	if err := agDaemon.SendHeartbeat(); err != nil {
		t.Fatalf("agent SendHeartbeat: %v", err)
	}
	repairedProxy, _ := exec.Command("git", "config", "--file", sandboxGitConfig, "--get", "http.proxy").Output()
	if strings.TrimSpace(string(repairedProxy)) != "http://"+proxyLn.Addr().String() {
		t.Fatalf("expected sandbox.gitconfig http.proxy to be self-healed, got %q", string(repairedProxy))
	}

	// =========================================================================
	// Final Assertions via Management REST API
	// =========================================================================
	deadline := time.Now().Add(6 * time.Second)
	var auditsResp struct {
		Items []model.PushAuditEvent `json:"items"`
		Total int64                  `json:"total"`
	}
	for time.Now().Before(deadline) {
		r, err := http.Get(adminBase + "/api/v1/audits?limit=30")
		if err == nil {
			_ = json.NewDecoder(r.Body).Decode(&auditsResp)
			_ = r.Body.Close()
			if auditsResp.Total >= 8 {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	if auditsResp.Total < 8 {
		t.Fatalf("expected at least 8 audit events (2 HTTPS, 1 SSH, 1 LFS, 1 SSH443, 1 SSH_BLOCKED, 1 HTTPS_BLOCKED, 1 AGENT_TAMPER), got %d", auditsResp.Total)
	}

	var sawHTTPS, sawSSH, sawLFS, sawSSH443, sawAgent bool
	var sawBlockedSSH, sawBlockedHTTP, sawTamperFinding bool
	var sawCriticalFingerprint, sawAWSSecret, sawCorpEmail bool

	for _, item := range auditsResp.Items {
		switch item.Protocol {
		case model.ProtocolHTTPS:
			sawHTTPS = true
			if item.Blocked {
				sawBlockedHTTP = true
			}
		case model.ProtocolSSH:
			sawSSH = true
			if item.Blocked {
				sawBlockedSSH = true
			}
		case model.ProtocolGitLFS:
			sawLFS = true
		case model.ProtocolSSHOver443:
			sawSSH443 = true
		case model.ProtocolAgent:
			sawAgent = true
		}

		dr, err := http.Get(fmt.Sprintf("%s/api/v1/audits/%d", adminBase, item.ID))
		if err != nil {
			t.Fatal(err)
		}
		var detail model.PushAuditEvent
		_ = json.NewDecoder(dr.Body).Decode(&detail)
		_ = dr.Body.Close()

		if detail.Blocked && detail.Protocol == model.ProtocolSSH {
			if len(detail.Files) == 0 || !strings.Contains(detail.Files[0].Path, "private_gitlab_leak.py") {
				t.Fatalf("expected blocked SSH push to include unpacked private_gitlab_leak.py, got %+v", detail.Files)
			}
		}
		if detail.Blocked && detail.Protocol == model.ProtocolHTTPS {
			if len(detail.Files) == 0 || !strings.Contains(detail.Files[0].Path, "selfhosted_leak.go") {
				t.Fatalf("expected blocked HTTPS push to include unpacked selfhosted_leak.go, got %+v", detail.Files)
			}
		}

		for _, f := range detail.Findings {
			if f.Category == model.CatRepoFingerprint && f.Severity == model.RiskCritical {
				sawCriticalFingerprint = true
			}
			if strings.Contains(f.RuleName, "AWS") {
				sawAWSSecret = true
			}
			if f.Category == model.CatCorpIdentity {
				sawCorpEmail = true
			}
			if strings.Contains(f.RuleName, "篡改") {
				sawTamperFinding = true
			}
		}
	}

	if !sawHTTPS || !sawSSH || !sawLFS || !sawSSH443 || !sawAgent {
		t.Fatalf("missing protocols: HTTPS=%v SSH=%v LFS=%v SSH443=%v AGENT=%v", sawHTTPS, sawSSH, sawLFS, sawSSH443, sawAgent)
	}
	if !sawBlockedSSH || !sawBlockedHTTP || !sawTamperFinding {
		t.Fatalf("missing Tier-B/blocking evidence: blockedSSH=%v blockedHTTP=%v tamper=%v", sawBlockedSSH, sawBlockedHTTP, sawTamperFinding)
	}
	if !sawCriticalFingerprint || !sawAWSSecret || !sawCorpEmail {
		t.Fatalf("missing DLP findings: fingerprint=%v aws=%v corpEmail=%v", sawCriticalFingerprint, sawAWSSecret, sawCorpEmail)
	}

	// Verify /api/v1/agents lists the online agent with tamper_count >= 1
	agResp, err := http.Get(adminBase + "/api/v1/agents")
	if err != nil {
		t.Fatal(err)
	}
	var agList struct {
		Items []model.AgentStatus `json:"items"`
	}
	_ = json.NewDecoder(agResp.Body).Decode(&agList)
	_ = agResp.Body.Close()
	if len(agList.Items) == 0 || !agList.Items[0].Online || agList.Items[0].TamperCount < 1 {
		t.Fatalf("expected 1 online agent with tamper_count >= 1, got %+v", agList.Items)
	}
}

func initBareRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, dir, nil, "init", "--bare", "-b", "main")
	runGitEnv(t, dir, nil, "config", "http.receivepack", "true")
}

func corpAuthorEnv(name, email string) []string {
	return append(os.Environ(),
		"GIT_AUTHOR_NAME="+name,
		"GIT_AUTHOR_EMAIL="+email,
		"GIT_COMMITTER_NAME="+name,
		"GIT_COMMITTER_EMAIL="+email,
	)
}

func runGitEnv(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	out, err := runGitEnvAllowErr(t, dir, env, args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return out
}

func runGitEnvAllowErr(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func generateTestClientKey(t *testing.T, path string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "e2e-test-client")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return path, sshPub
}

func startInMemorySSHAgent(t *testing.T) (string, ssh.PublicKey, func()) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	kr := sshagent.NewKeyring()
	if err := kr.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "in-memory-agent-key"}); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = sshagent.ServeAgent(kr, conn)
			}(c)
		}
	}()
	return sockPath, sshPub, func() { _ = ln.Close() }
}

func startUpstreamSSHGitServer(t *testing.T, repoRoot string, expectedKey ssh.PublicKey, hitCounter *atomic.Int64) (string, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if hitCounter != nil {
				hitCounter.Add(1)
			}
			if bytes.Equal(key.Marshal(), expectedKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range chReqs {
							if r.Type == "env" {
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								continue
							}
							if r.Type == "exec" {
								var payload struct{ Command string }
								_ = ssh.Unmarshal(r.Payload, &payload)
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								fields := strings.Fields(payload.Command)
								if len(fields) >= 1 && fields[0] == "echo" {
									_, _ = io.WriteString(ch, strings.Join(fields[1:], " ")+"\n")
									var eb [4]byte
									_, _ = ch.SendRequest("exit-status", false, eb[:])
									return
								}

								bin := fields[0]
								repoRel := strings.TrimPrefix(strings.Trim(fields[len(fields)-1], `"'`), "/")
								repoAbs := filepath.Join(repoRoot, repoRel)

								cmd := exec.Command(bin, repoAbs)
								stdin, _ := cmd.StdinPipe()
								stdout, _ := cmd.StdoutPipe()
								stderr, _ := cmd.StderrPipe()
								_ = cmd.Start()

								var wg sync.WaitGroup
								wg.Add(3)
								go func() { defer wg.Done(); _, _ = io.Copy(stdin, ch); _ = stdin.Close() }()
								go func() { defer wg.Done(); _, _ = io.Copy(ch, stdout) }()
								go func() { defer wg.Done(); _, _ = io.Copy(ch.Stderr(), stderr) }()
								err := cmd.Wait()
								wg.Wait()

								code := uint32(0)
								if err != nil {
									code = 1
								}
								var eb [4]byte
								eb[3] = byte(code)
								_, _ = ch.SendRequest("exit-status", false, eb[:])
								return
							}
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
						}
					}()
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}
