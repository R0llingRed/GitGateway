package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gitgateway/internal/agent"
)

func main() {
	var cfg agent.Config
	var once bool

	flag.StringVar(&cfg.AdminURL, "admin-url", envOr("GITGW_ADMIN_URL", "http://127.0.0.1:9090"), "Central GitGateway Admin API URL")
	flag.StringVar(&cfg.ProxyURL, "proxy-url", envOr("GITGW_PROXY_URL", "http://127.0.0.1:8080"), "GitGateway HTTPS MITM proxy URL")
	flag.StringVar(&cfg.SSHServerAddr, "ssh-addr", envOr("GITGW_SSH_SERVER", "127.0.0.1:2222"), "GitGateway SSH Bastion address")
	flag.StringVar(&cfg.AgentDir, "agent-dir", envOr("GITGW_AGENT_DIR", "./gitgw-agent-data"), "Local agent state & synced CA bundle directory")
	flag.StringVar(&cfg.MonitoredGitConfigPath, "gitconfig", envOr("GITGW_MONITORED_GITCONFIG", ""), "Explicit gitconfig file path to monitor and self-heal")
	flag.StringVar(&cfg.GitShimPath, "git-shim", envOr("GITGW_GIT_SHIM", ""), "Path to deployed gitgw-git shim")
	flag.StringVar(&cfg.SSHShimPath, "ssh-shim", envOr("GITGW_SSH_SHIM", ""), "Path to deployed gitgw-ssh shim")
	flag.StringVar(&cfg.BypassHosts, "bypass-hosts", envOr("GITGW_BYPASS_HOSTS", "*.corp.internal"), "Comma-separated internal Git hosts")
	flag.BoolVar(&cfg.KillUnproxiedPush, "kill-unproxied-push", false, "Terminate unproxied direct git-receive-pack push processes")
	flag.DurationVar(&cfg.HeartbeatInterval, "heartbeat", 15*time.Second, "Heartbeat interval")
	flag.DurationVar(&cfg.PollInterval, "poll", 2*time.Second, "Config & process poll interval")
	flag.BoolVar(&once, "once", false, "Run a single sync + enforce + heartbeat cycle and exit")
	flag.Parse()

	d, err := agent.NewDaemon(cfg)
	if err != nil {
		log.Fatalf("gitgw-agent init error: %v", err)
	}

	if once {
		_ = d.SyncCABundle()
		if err := d.EnforceGitConfig(); err != nil {
			log.Printf("enforce warning: %v", err)
		}
		_ = d.ScanProcessesOnce()
		if err := d.SendHeartbeat(); err != nil {
			log.Fatalf("heartbeat failed: %v", err)
		}
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log.Printf("[gitgw-agent] running (admin=%s proxy=%s ssh=%s)", cfg.AdminURL, cfg.ProxyURL, cfg.SSHServerAddr)
	d.Run(ctx)
}

func envOr(k, fb string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fb
}
