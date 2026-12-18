package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gitgateway/internal/api"
	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/proxy"
	"gitgateway/internal/sshbastion"
	"gitgateway/internal/store"
)

func main() {
	cfg, err := config.ParseFlags(os.Args[1:])
	if err != nil {
		log.Fatalf("invalid flags: %v", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		log.Fatalf("failed to open sqlite store: %v", err)
	}
	defer st.Close()

	caMgr, err := ca.LoadOrCreate(cfg.CertsDir())
	if err != nil {
		log.Fatalf("failed to initialize CA manager: %v", err)
	}

	engine := dlp.NewEngine(cfg.CorpDomains)
	pipeline := audit.NewPipeline(st, engine)

	proxyLn, err := net.Listen("tcp", cfg.ProxyAddr)
	if err != nil {
		log.Fatalf("failed to bind HTTPS MITM proxy %s: %v", cfg.ProxyAddr, err)
	}
	sshLn, err := net.Listen("tcp", cfg.SSHAddr)
	if err != nil {
		log.Fatalf("failed to bind SSH Git bastion %s: %v", cfg.SSHAddr, err)
	}
	adminLn, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		log.Fatalf("failed to bind Management console %s: %v", cfg.AdminAddr, err)
	}

	proxyHandler := proxy.NewServerWithOptions(proxy.Options{
		CA:                     caMgr,
		Store:                  st,
		Pipeline:               pipeline,
		MaxInspectBytes:        cfg.MaxInspectBytes,
		UpstreamInsecure:       cfg.UpstreamInsecureSkipVerify,
		ListenAddr:             proxyLn.Addr().String(),
		TrustedProxyMode:       cfg.TrustedProxyMode,
		UpstreamForbiddenCIDRs: cfg.UpstreamForbiddenCIDRs,
	})
	proxySrv := &http.Server{Handler: proxyHandler}

	sshSrv, err := sshbastion.NewServer(cfg.CertsDir(), st, pipeline, cfg.MaxInspectBytes, cfg.UpstreamSSHFallbackKey)
	if err != nil {
		log.Fatalf("failed to initialize SSH bastion: %v", err)
	}

	apiHandler := api.NewServer(cfg, st, caMgr, pipeline)
	adminSrv := &http.Server{Handler: apiHandler}

	go func() {
		if err := proxySrv.Serve(proxyLn); err != nil && err != http.ErrServerClosed {
			log.Printf("[https-proxy] server error: %v", err)
		}
	}()
	go func() {
		if err := sshSrv.Serve(sshLn); err != nil {
			log.Printf("[ssh-bastion] server error: %v", err)
		}
	}()
	go func() {
		if err := adminSrv.Serve(adminLn); err != nil && err != http.ErrServerClosed {
			log.Printf("[admin-api] server error: %v", err)
		}
	}()

	fmt.Printf(`
================================================================
  GitGateway Enterprise Code Exfiltration Monitoring Platform
================================================================
  HTTPS MITM Proxy : http://%s
  SSH Git Bastion  : ssh://%s
  SecOps Console   : http://%s
  Root CA SHA-256  : %s
  SQLite Database  : %s
================================================================
`, proxyLn.Addr().String(), sshLn.Addr().String(), adminLn.Addr().String(), caMgr.CAFingerprintSHA256(), cfg.DBPath())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("shutting down GitGateway...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
	_ = sshSrv.Close()
}
