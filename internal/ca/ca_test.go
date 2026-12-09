package ca

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
)

func TestCAAndLeafCertDomainAndIP(t *testing.T) {
	dir := t.TempDir()
	mgr, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	// Reload from disk to ensure persistence works cleanly.
	mgr2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("reload LoadOrCreate: %v", err)
	}
	if mgr.CAFingerprintSHA256() != mgr2.CAFingerprintSHA256() {
		t.Fatalf("CA fingerprint mismatch after reload")
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mgr2.CACertPEM()) {
		t.Fatalf("failed to append CA PEM to pool")
	}

	for _, target := range []struct {
		host       string
		serverName string
	}{
		{"github.com:443", "github.com"},
		{"127.0.0.1:8443", "127.0.0.1"},
	} {
		leaf, err := mgr2.GetOrCreateLeafCert(target.host)
		if err != nil {
			t.Fatalf("GetOrCreateLeafCert(%s): %v", target.host, err)
		}

		c1, c2 := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			srv := tls.Server(c1, &tls.Config{
				Certificates: []tls.Certificate{*leaf},
			})
			errCh <- srv.Handshake()
			_ = srv.Close()
		}()

		cli := tls.Client(c2, &tls.Config{
			RootCAs:    pool,
			ServerName: target.serverName,
		})
		if err := cli.Handshake(); err != nil {
			t.Fatalf("client TLS handshake for %s failed: %v", target.host, err)
		}
		_ = cli.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("server TLS handshake for %s failed: %v", target.host, err)
		}
	}

	bundle := string(mgr2.BuildMergedCABundle())
	if !strings.Contains(bundle, "GitGateway Enterprise Root CA") {
		t.Fatalf("merged bundle missing GitGateway Enterprise Root CA marker")
	}
	if !strings.Contains(bundle, "BEGIN CERTIFICATE") {
		t.Fatalf("merged bundle missing PEM certificates")
	}
}
