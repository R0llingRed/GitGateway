package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Manager manages the enterprise MITM Root CA, dynamic leaf certificates, and merged CA bundle.
type Manager struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caCertPEM  []byte
	certsDir   string
	leafCache  sync.Map // host -> *cachedLeaf
	bundleOnce sync.Once
	bundlePEM  []byte
}

type cachedLeaf struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// LoadOrCreate loads an existing Root CA from certsDir or creates a new 10-year ECDSA P-256 CA.
func LoadOrCreate(certsDir string) (*Manager, error) {
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create certs dir: %w", err)
	}
	certPath := filepath.Join(certsDir, "ca.crt")
	keyPath := filepath.Join(certsDir, "ca.key")

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		cert, key, err := parseCA(certPEM, keyPEM)
		if err == nil {
			return &Manager{
				caCert:    cert,
				caKey:     key,
				caCertPEM: certPEM,
				certsDir:  certsDir,
			}, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "GitGateway Enterprise Root CA",
			Organization: []string{"Enterprise Security"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          subjectKeyID(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	outCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	outKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, outCertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, outKeyPEM, 0o600); err != nil {
		return nil, err
	}

	return &Manager{
		caCert:    parsedCert,
		caKey:     key,
		caCertPEM: outCertPEM,
		certsDir:  certsDir,
	}, nil
}

// CACertPEM returns the PEM-encoded Root CA certificate.
func (m *Manager) CACertPEM() []byte {
	return append([]byte(nil), m.caCertPEM...)
}

// CAFingerprintSHA256 returns the colon-separated SHA-256 fingerprint of the Root CA.
func (m *Manager) CAFingerprintSHA256() string {
	sum := sha256.Sum256(m.caCert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

// CASubject returns the Root CA common name / subject string.
func (m *Manager) CASubject() string {
	return m.caCert.Subject.CommonName
}

// CANotAfter returns the Root CA expiration timestamp.
func (m *Manager) CANotAfter() time.Time {
	return m.caCert.NotAfter
}

// BuildMergedCABundle appends GitGateway Root CA onto the host system's public CA bundle
// so OpenSSL-based Git clients trust both passthrough public websites and MITM Git hosts.
func (m *Manager) BuildMergedCABundle() []byte {
	m.bundleOnce.Do(func() {
		candidates := []string{
			"/etc/ssl/cert.pem",
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/pki/tls/certs/ca-bundle.crt",
			"/usr/local/etc/openssl@3/cert.pem",
		}
		var buf bytes.Buffer
		for _, p := range candidates {
			if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
				buf.Write(data)
				if !bytes.HasSuffix(data, []byte("\n")) {
					buf.WriteByte('\n')
				}
				break
			}
		}
		buf.WriteString("\n# GitGateway Enterprise Root CA\n")
		buf.Write(m.caCertPEM)
		m.bundlePEM = buf.Bytes()
	})
	return append([]byte(nil), m.bundlePEM...)
}

// GetOrCreateLeafCert returns a cached or freshly minted leaf TLS certificate for host (hostname or IP).
func (m *Manager) GetOrCreateLeafCert(host string) (*tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "" {
		return nil, fmt.Errorf("empty host for leaf cert")
	}

	now := time.Now().UTC()
	if v, ok := m.leafCache.Load(host); ok {
		entry := v.(*cachedLeaf)
		if now.Add(24 * time.Hour).Before(entry.expiresAt) {
			return entry.cert, nil
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	expiresAt := now.Add(365 * 24 * time.Hour) // <= 397 days for macOS/Apple TLS policy
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"GitGateway MITM"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              expiresAt,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        m.caCert.SubjectKeyId,
		SubjectKeyId:          subjectKeyID(&leafKey.PublicKey),
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &leafKey.PublicKey, m.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, m.caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	m.leafCache.Store(host, &cachedLeaf{
		cert:      tlsCert,
		expiresAt: expiresAt,
	})
	return tlsCert, nil
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, nil, fmt.Errorf("invalid ca cert pem")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, nil, fmt.Errorf("invalid ca key pem")
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	return rand.Int(rand.Reader, limit)
}

func subjectKeyID(pub *ecdsa.PublicKey) []byte {
	raw, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha1.Sum(raw)
	return sum[:]
}
