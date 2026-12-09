package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitgateway/internal/model"
)

// Config configures the endpoint security daemon.
type Config struct {
	AdminURL               string
	ProxyURL               string
	SSHServerAddr          string
	AgentDir               string
	MonitoredGitConfigPath string // Explicit gitconfig path to monitor & self-heal (e.g., system gitconfig or sandbox path)
	GitShimPath            string
	SSHShimPath            string
	BypassHosts            string
	KillUnproxiedPush      bool
	ProcessMatchScope      string // Optional substring guard for safe scoped scanning/testing
	HeartbeatInterval      time.Duration
	PollInterval           time.Duration
	Version                string
}

// Daemon runs CA sync, gitconfig anti-tamper self-healing, unproxied push process detection, and heartbeats.
type Daemon struct {
	cfg                Config
	agentID            string
	hostname           string
	username           string
	httpClient         *http.Client
	mu                 sync.Mutex
	tamperCount        int64
	blockedBypassCount int64
	configIntact       bool
	seenBypassPIDs     map[int]bool
	listProcsFn        func() ([]procEntry, error)
	killProcFn         func(pid int) error
}

type procEntry struct {
	PID  int
	Comm string
	Args string
}

// NewDaemon creates a configured endpoint security daemon.
func NewDaemon(cfg Config) (*Daemon, error) {
	if cfg.AdminURL == "" {
		cfg.AdminURL = "http://127.0.0.1:9090"
	}
	if cfg.ProxyURL == "" {
		cfg.ProxyURL = "http://127.0.0.1:8080"
	}
	if cfg.SSHServerAddr == "" {
		cfg.SSHServerAddr = "127.0.0.1:2222"
	}
	if cfg.AgentDir == "" {
		cfg.AgentDir = "./gitgw-agent-data"
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.Version == "" {
		cfg.Version = "2.0.0-tierB"
	}
	if err := os.MkdirAll(cfg.AgentDir, 0o755); err != nil {
		return nil, err
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "unknown-host"
	}
	uname := currentUsername()
	sum := sha256.Sum256([]byte(host + "|" + uname + "|" + runtime.GOOS))
	agentID := fmt.Sprintf("%s-%s", strings.ToLower(host), hex.EncodeToString(sum[:4]))

	d := &Daemon{
		cfg:            cfg,
		agentID:        agentID,
		hostname:       host,
		username:       uname,
		httpClient:     &http.Client{Timeout: 5 * time.Second},
		configIntact:   true,
		seenBypassPIDs: make(map[int]bool),
		listProcsFn:    listSystemProcesses,
		killProcFn:     killSystemProcess,
	}
	return d, nil
}

// CABundlePath returns the local synced merged CA bundle path.
func (d *Daemon) CABundlePath() string {
	return filepath.Join(d.cfg.AgentDir, "ca-bundle.crt")
}

// Run starts the daemon loop until ctx is canceled.
func (d *Daemon) Run(ctx context.Context) {
	if err := d.SyncCABundle(); err != nil {
		log.Printf("[gitgw-agent] initial CA bundle sync warning: %v", err)
	}
	_ = d.EnforceGitConfig()
	_ = d.SendHeartbeat()

	hbTicker := time.NewTicker(d.cfg.HeartbeatInterval)
	pollTicker := time.NewTicker(d.cfg.PollInterval)
	caTicker := time.NewTicker(5 * time.Minute)
	defer hbTicker.Stop()
	defer pollTicker.Stop()
	defer caTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollTicker.C:
			_ = d.EnforceGitConfig()
			_ = d.ScanProcessesOnce()
		case <-hbTicker.C:
			_ = d.SendHeartbeat()
		case <-caTicker.C:
			_ = d.SyncCABundle()
		}
	}
}

// SyncCABundle downloads the merged public+enterprise CA bundle from the central gateway.
func (d *Daemon) SyncCABundle() error {
	resp, err := d.httpClient.Get(strings.TrimRight(d.cfg.AdminURL, "/") + "/api/v1/enroll/ca-bundle.crt")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ca-bundle status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return err
	}
	return os.WriteFile(d.CABundlePath(), data, 0o644)
}

// EnforceGitConfig verifies and self-heals the monitored gitconfig file when tampered.
func (d *Daemon) EnforceGitConfig() error {
	cfgPath := d.cfg.MonitoredGitConfigPath
	if cfgPath == "" {
		return nil
	}

	desiredSSHCmd := d.desiredSSHCommand()
	desiredHeader := fmt.Sprintf("X-GitGW-Device: %s/%s", d.hostname, d.username)

	expected := []struct {
		key string
		val string
	}{
		{"http.proxy", d.cfg.ProxyURL},
		{"https.proxy", d.cfg.ProxyURL},
		{"http.sslVerify", "true"},
		{"ssh.variant", "ssh"},
		{"core.sshCommand", desiredSSHCmd},
		{"http.extraHeader", desiredHeader},
	}
	if _, err := os.Stat(d.CABundlePath()); err == nil {
		expected = append(expected, struct {
			key string
			val string
		}{"http.sslCAInfo", d.CABundlePath()})
	}

	_, fileExists := os.Stat(cfgPath)
	var drifts []string

	for _, item := range expected {
		cur := getGitConfigValue(cfgPath, item.key)
		if cur != item.val {
			if fileExists == nil {
				drifts = append(drifts, fmt.Sprintf("%s=%q (应为 %q)", item.key, cur, item.val))
			}
			if err := setGitConfigValue(cfgPath, item.key, item.val); err != nil {
				return err
			}
		}
	}

	// Remove unauthorized URL-level http.<url>.proxy overrides from the monitored gitconfig.
	for _, k := range findTamperedURLProxyKeys(cfgPath, d.cfg.BypassHosts, d.cfg.ProxyURL) {
		drifts = append(drifts, fmt.Sprintf("unset %s", k))
		_ = exec.Command("git", "config", "--file", cfgPath, "--unset-all", k).Run()
	}

	if len(drifts) > 0 {
		d.mu.Lock()
		d.tamperCount++
		d.configIntact = true
		d.mu.Unlock()

		d.reportEvent(model.AgentEventRequest{
			AgentID:   d.agentID,
			Hostname:  d.hostname,
			Username:  d.username,
			EventType: "AGENT_CONFIG_TAMPER",
			Severity:  model.RiskHigh,
			Title:     "终端 Git 受控配置遭篡改并已自动自愈",
			Target:    cfgPath,
			Evidence:  strings.Join(drifts, "; "),
		})
	}
	return nil
}

// ScanProcessesOnce inspects running processes for unproxied git-receive-pack or remote push bypasses.
func (d *Daemon) ScanProcessesOnce() error {
	procs, err := d.listProcsFn()
	if err != nil {
		return err
	}
	for _, p := range procs {
		if d.cfg.ProcessMatchScope != "" && !strings.Contains(p.Args, d.cfg.ProcessMatchScope) {
			continue
		}
		if !isUnproxiedPushProcess(p, d.cfg.SSHServerAddr, d.cfg.ProxyURL) {
			continue
		}
		d.mu.Lock()
		alreadySeen := d.seenBypassPIDs[p.PID]
		d.seenBypassPIDs[p.PID] = true
		d.mu.Unlock()
		if alreadySeen {
			continue
		}

		actionNote := "已检测到直连推送旁路行为（仅记录告警）"
		if d.cfg.KillUnproxiedPush {
			if err := d.killProcFn(p.PID); err == nil {
				actionNote = "已主动终止未走网关的直连推送进程"
			}
		}

		d.mu.Lock()
		d.blockedBypassCount++
		d.mu.Unlock()

		d.reportEvent(model.AgentEventRequest{
			AgentID:   d.agentID,
			Hostname:  d.hostname,
			Username:  d.username,
			EventType: "AGENT_UNPROXIED_PUSH",
			Severity:  model.RiskCritical,
			Title:     "终端检测到未走网关的直连 Git Push 绕过行为",
			Target:    fmt.Sprintf("PID %d (%s)", p.PID, p.Comm),
			Evidence:  fmt.Sprintf("%s | Cmd: %s", actionNote, truncate(p.Args, 200)),
		})
	}
	return nil
}

// SendHeartbeat publishes current agent health and tamper counters to the central gateway.
func (d *Daemon) SendHeartbeat() error {
	d.mu.Lock()
	tc := d.tamperCount
	bc := d.blockedBypassCount
	ci := d.configIntact
	d.mu.Unlock()

	shimReady := false
	if d.cfg.GitShimPath != "" {
		if _, err := os.Stat(d.cfg.GitShimPath); err == nil {
			shimReady = true
		}
	}
	if d.cfg.SSHShimPath != "" {
		if _, err := os.Stat(d.cfg.SSHShimPath); err == nil {
			shimReady = true
		}
	}

	payload := model.AgentStatus{
		AgentID:            d.agentID,
		Hostname:           d.hostname,
		Username:           d.username,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Version:            d.cfg.Version,
		ShimReady:          shimReady,
		ConfigIntact:       ci,
		TamperCount:        tc,
		BlockedBypassCount: bc,
		LastSeenAt:         time.Now().UTC(),
	}
	return d.postJSON("/api/v1/agent/heartbeat", payload)
}

func (d *Daemon) desiredSSHCommand() string {
	sshBin := d.cfg.SSHShimPath
	if sshBin == "" {
		sshBin = "gitgw-ssh"
	}
	return fmt.Sprintf("%s --gateway %s", sshBin, d.cfg.SSHServerAddr)
}

func (d *Daemon) reportEvent(ev model.AgentEventRequest) {
	_ = d.postJSON("/api/v1/agent/events", ev)
}

func (d *Daemon) postJSON(path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	url := strings.TrimRight(d.cfg.AdminURL, "/") + path
	resp, err := d.httpClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("POST %s returned %d", path, resp.StatusCode)
	}
	return nil
}

func getGitConfigValue(filePath, key string) string {
	out, err := exec.Command("git", "config", "--file", filePath, "--get", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func setGitConfigValue(filePath, key, val string) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	return exec.Command("git", "config", "--file", filePath, key, val).Run()
}

func isUnproxiedPushProcess(p procEntry, sshGateway, _ string) bool {
	argsLower := strings.ToLower(p.Args)
	commBase := strings.ToLower(filepath.Base(p.Comm))
	if strings.Contains(argsLower, "gitgw-ssh") || strings.Contains(argsLower, "gitgw-git") || strings.Contains(argsLower, "gitgw-agent") {
		return false
	}
	if sshGateway != "" && strings.Contains(argsLower, strings.ToLower(sshGateway)) {
		return false
	}
	// Detect direct SSH invoking git-receive-pack bypassing gitgw-ssh
	return (commBase == "ssh" || commBase == "ssh.exe" || strings.Contains(argsLower, "/ssh ")) && strings.Contains(argsLower, "git-receive-pack")
}

func findTamperedURLProxyKeys(filePath, bypassCSV, proxyURL string) []string {
	out, err := exec.Command("git", "config", "--file", filePath, "--get-regexp", `^http\..*\.proxy$`).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	var keys []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "http.proxy" || !strings.HasPrefix(strings.ToLower(k), "http.") || !strings.HasSuffix(strings.ToLower(k), ".proxy") {
			continue
		}
		urlPart := k[len("http.") : len(k)-len(".proxy")]
		if u, err := url.Parse(urlPart); err == nil && u.Host != "" {
			host := u.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if matchesBypassHost(host, bypassCSV) {
				continue
			}
		}
		if v == proxyURL {
			continue
		}
		keys = append(keys, k)
	}
	return keys
}

func matchesBypassHost(host, bypassCSV string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	for _, pat := range strings.Split(bypassCSV, ",") {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			if strings.HasSuffix(h, p[1:]) {
				return true
			}
		} else if h == p {
			return true
		}
	}
	return false
}

func listSystemProcesses() ([]procEntry, error) {
	if runtime.GOOS == "windows" {
		out, err := exec.Command("powershell", "-NoProfile", "-Command",
			`Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)\t$($_.Name)\t$($_.CommandLine)" }`).Output()
		if err != nil {
			return nil, err
		}
		var res []procEntry
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "\t", 3)
			if len(parts) < 3 {
				continue
			}
			pid, err := strconv.Atoi(parts[0])
			if err != nil {
				continue
			}
			res = append(res, procEntry{PID: pid, Comm: parts[1], Args: parts[2]})
		}
		return res, nil
	}

	out, err := exec.Command("ps", "-axo", "pid=,comm=,args=").Output()
	if err != nil {
		return nil, err
	}
	var res []procEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		res = append(res, procEntry{
			PID:  pid,
			Comm: fields[1],
			Args: strings.Join(fields[2:], " "),
		})
	}
	return res, nil
}

func killSystemProcess(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return os.Getenv("USERNAME")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
