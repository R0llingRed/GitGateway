package sshbastion

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gitgateway/internal/audit"
	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/store"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Server implements a transparent SSH Git Bastion Proxy with SSH Agent Forwarding
// and zero-blocking git-receive-pack inspection / self-hosted GitLab forensic blocking.
type Server struct {
	config          *ssh.ServerConfig
	store           *store.Store
	pipeline        *audit.Pipeline
	maxInspectBytes int64
	fallbackSigner  ssh.Signer
	mu              sync.Mutex
	listener        net.Listener
	wg              sync.WaitGroup
}

// NewServer creates an SSH Git bastion server using a persistent Ed25519 host key in certsDir.
func NewServer(certsDir string, st *store.Store, pipeline *audit.Pipeline, maxInspectBytes int64, fallbackKeyPath string) (*Server, error) {
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		return nil, err
	}
	hostKey, err := loadOrCreateHostKey(filepath.Join(certsDir, "ssh_host_ed25519_key"))
	if err != nil {
		return nil, fmt.Errorf("ssh host key: %w", err)
	}

	var fallbackSigner ssh.Signer
	if fallbackKeyPath != "" {
		if keyData, err := os.ReadFile(fallbackKeyPath); err == nil {
			if s, err := ssh.ParsePrivateKey(keyData); err == nil {
				fallbackSigner = s
			}
		}
	}

	srv := &Server{
		store:           st,
		pipeline:        pipeline,
		maxInspectBytes: maxInspectBytes,
		fallbackSigner:  fallbackSigner,
	}

	sshCfg := &ssh.ServerConfig{
		NoClientAuth: true,
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{
				Extensions: map[string]string{
					"client-key-fp": ssh.FingerprintSHA256(key),
				},
			}, nil
		},
	}
	sshCfg.AddHostKey(hostKey)
	srv.config = sshCfg
	return srv, nil
}

// Serve accepts incoming SSH connections on ln until closed.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				return nil
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn)
		}()
	}
}

// Close closes the SSH listener.
func (s *Server) Close() error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) handleConn(netConn net.Conn) {
	defer netConn.Close()

	sshConn, chans, reqs, err := ssh.NewServerConn(netConn, s.config)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	clientIP := clientIP(netConn.RemoteAddr().String())

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, chReqs, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(sshConn, ch, chReqs, clientIP)
	}
}

func (s *Server) handleSession(sshConn *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request, clientIP string) {
	defer ch.Close()

	envVars := map[string]string{}
	agentRequested := false

	for req := range reqs {
		switch req.Type {
		case "auth-agent-req@openssh.com":
			agentRequested = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "env":
			var kv struct {
				Name  string
				Value string
			}
			if err := ssh.Unmarshal(req.Payload, &kv); err == nil {
				envVars[kv.Name] = kv.Value
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "exec":
			var cmdPayload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &cmdPayload); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			exitCode := s.execGitCommand(sshConn, ch, clientIP, cmdPayload.Command, envVars, agentRequested)
			sendExitStatus(ch, exitCode)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *Server) execGitCommand(
	sshConn *ssh.ServerConn,
	ch ssh.Channel,
	clientIP string,
	rawCmd string,
	envVars map[string]string,
	agentRequested bool,
) uint32 {
	targetSpec, deviceID, tamper, gitCmd := parseExecEnvelope(rawCmd, envVars)
	if targetSpec == "" {
		// Fallback: allow encoding user+host in SSH username e.g. emp+git@github.com:22
		targetSpec = sshConn.User()
	}

	employee, remoteUser, targetHost, targetPort := parseTargetSpec(sshConn.User(), targetSpec)
	if targetHost == "" {
		_, _ = io.WriteString(ch.Stderr(), "GitGateway SSH Bastion: missing target host (expected GITGW_TARGET=user@host:port)\n")
		return 1
	}

	action, repoPath, allowed := validateGitCommand(gitCmd)
	if !allowed {
		_, _ = fmt.Fprintf(ch.Stderr(), "GitGateway SSH Bastion: command rejected by policy (only Git transfer commands allowed): %q\n", gitCmd)
		return 1
	}

	upAddr := net.JoinHostPort(targetHost, targetPort)
	targetURL := fmt.Sprintf("ssh://%s@%s%s", remoteUser, upAddr, repoPath)
	if targetPort == "22" {
		targetURL = fmt.Sprintf("ssh://%s@%s%s", remoteUser, targetHost, repoPath)
	}

	// Self-hosted personal GitLab / custom SSH port check before touching upstream.
	var extraFindings []model.Finding
	isLFSUploadAuth := action == "git-lfs-authenticate" && strings.Contains(strings.ToLower(gitCmd), "upload")
	if s.store != nil && (action == "git-receive-pack" || isLFSUploadAuth) {
		if guard, err := s.store.GetSelfHostedGuardSettings(); err == nil && guard.Enabled {
			if whitelists, err := s.store.ListWhitelists(); err == nil {
				proto := model.ProtocolSSH
				if isLFSUploadAuth {
					proto = model.ProtocolGitLFS
				}
				shouldBlock, reasons, findings := dlp.ClassifyDestination(
					proto, "ssh", targetHost, targetPort, repoPath, targetURL, guard, whitelists,
				)
				extraFindings = findings
				if shouldBlock {
					if isLFSUploadAuth {
						s.pipeline.RecordLFSUpload(model.ProtocolGitLFS, clientIP, deviceID, employee, remoteUser, upAddr, repoPath, targetURL, 0, 0, 0, "BLOCKED")
						_, _ = io.WriteString(ch.Stderr(), "[GitGateway 安全阻断] 禁止向个人自建或未授权 Git 私服上传 Git LFS 对象（原因："+strings.Join(reasons, "；")+"）。\n")
						return 1
					}
					return s.honeypotBlockSSHPush(ch, clientIP, deviceID, employee, remoteUser, upAddr, repoPath, targetURL, tamper, reasons, findings)
				}
			}
		}
	}

	// Build upstream authentication methods via Agent Forwarding + optional fallback key.
	var authMethods []ssh.AuthMethod
	var agentCh ssh.Channel
	if agentRequested {
		var err error
		agentCh, agentReqs, err := sshConn.OpenChannel("auth-agent@openssh.com", nil)
		if err == nil {
			go ssh.DiscardRequests(agentReqs)
			defer agentCh.Close()
			ag := agent.NewClient(agentCh)
			authMethods = append(authMethods, ssh.PublicKeysCallback(ag.Signers))
		}
	}
	if s.fallbackSigner != nil {
		authMethods = append(authMethods, ssh.PublicKeys(s.fallbackSigner))
	}
	_ = agentCh

	upCfg := &ssh.ClientConfig{
		User:            remoteUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Bastion transparent proxy to arbitrary Git hosts
		Timeout:         15 * time.Second,
	}

	start := time.Now()
	upClient, err := ssh.Dial("tcp", upAddr, upCfg)
	if err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "GitGateway SSH Bastion: failed to connect upstream %s: %v\n", upAddr, err)
		return 1
	}
	defer upClient.Close()

	upSess, err := upClient.NewSession()
	if err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "GitGateway SSH Bastion: failed to open upstream session: %v\n", err)
		return 1
	}
	defer upSess.Close()

	if gp, ok := envVars["GIT_PROTOCOL"]; ok && gp != "" {
		_ = upSess.Setenv("GIT_PROTOCOL", gp)
	}

	upStdin, err := upSess.StdinPipe()
	if err != nil {
		return 1
	}
	upStdout, err := upSess.StdoutPipe()
	if err != nil {
		return 1
	}
	upStderr, err := upSess.StderrPipe()
	if err != nil {
		return 1
	}

	if err := upSess.Start(gitCmd); err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "GitGateway SSH Bastion: upstream exec failed: %v\n", err)
		return 1
	}

	var tap *cappedBuffer
	var stdinReader io.Reader = ch
	if action == "git-receive-pack" {
		tap = &cappedBuffer{limit: s.maxInspectBytes}
		stdinReader = io.TeeReader(ch, tap)
	}

	var copyWG sync.WaitGroup
	copyWG.Add(3)

	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(upStdin, stdinReader)
		_ = upStdin.Close()
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(ch, upStdout)
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(ch.Stderr(), upStderr)
	}()

	waitErr := upSess.Wait()
	copyWG.Wait()

	exitCode := uint32(0)
	upStatus := "0"
	if waitErr != nil {
		if exitErr, ok := waitErr.(*ssh.ExitError); ok {
			exitCode = uint32(exitErr.ExitStatus())
			upStatus = fmt.Sprintf("exit %d", exitCode)
		} else {
			exitCode = 1
			upStatus = waitErr.Error()
		}
	}

	if tap != nil {
		durMs := time.Since(start).Milliseconds()
		rawBytes := tap.Bytes()
		truncated := tap.truncated
		go s.pipeline.RecordGitPush(audit.PushInput{
			Protocol:       model.ProtocolSSH,
			ClientIP:       clientIP,
			DeviceID:       deviceID,
			Employee:       employee,
			RemoteUser:     remoteUser,
			TargetHost:     upAddr,
			RepoPath:       repoPath,
			TargetURL:      targetURL,
			Action:         "git-receive-pack",
			DurationMs:     durMs,
			UpstreamStatus: upStatus,
			TamperEvidence: tamper,
			ExtraFindings:  extraFindings,
			RawPayload:     rawBytes,
			Truncated:      truncated,
		})
	}

	return exitCode
}

func (s *Server) honeypotBlockSSHPush(
	ch ssh.Channel,
	clientIP, deviceID, employee, remoteUser, upAddr, repoPath, targetURL, tamper string,
	reasons []string,
	findings []model.Finding,
) uint32 {
	start := time.Now()
	pkt := func(msg string) string {
		return fmt.Sprintf("%04x%s", len(msg)+4, msg)
	}
	// Advertise empty repo without side-band-64k so git send-pack streams its PACK directly and cleanly reads report-status.
	adv := pkt("0000000000000000000000000000000000000000 capabilities^{}\x00report-status delete-refs ofs-delta agent=gitgateway/2.0\n") + "0000"
	_, _ = io.WriteString(ch, adv)

	data, _ := io.ReadAll(io.LimitReader(ch, s.maxInspectBytes+1))
	truncated := false
	if int64(len(data)) > s.maxInspectBytes {
		data = data[:s.maxInspectBytes]
		truncated = true
	}

	s.pipeline.RecordGitPush(audit.PushInput{
		Protocol:       model.ProtocolSSH,
		ClientIP:       clientIP,
		DeviceID:       deviceID,
		Employee:       employee,
		RemoteUser:     remoteUser,
		TargetHost:     upAddr,
		RepoPath:       repoPath,
		TargetURL:      targetURL,
		Action:         "git-receive-pack",
		DurationMs:     time.Since(start).Milliseconds(),
		UpstreamStatus: "BLOCKED",
		Blocked:        true,
		TamperEvidence: tamper,
		ExtraFindings:  findings,
		RawPayload:     data,
		Truncated:      truncated,
	})

	blockMsg := "[GitGateway 安全阻断] 禁止向个人自建或未授权 Git 私服推送代码（原因：" +
		strings.Join(reasons, "；") + "）。本次推送内容已被网关完整取证审计。\n"
	_, _ = io.WriteString(ch.Stderr(), blockMsg)
	_, _ = io.WriteString(ch, pkt("unpack [GitGateway BLOCKED]\n")+"0000")
	return 1
}

// parseExecEnvelope parses optional prefix metadata:
// GITGW_TARGET=git@host:port GITGW_DEVICE=PC/user GITGW_TAMPER=... git-receive-pack '/org/repo.git'
func parseExecEnvelope(raw string, envVars map[string]string) (target, device, tamper, gitCmd string) {
	s := strings.TrimSpace(raw)
	device = envVars["GITGW_DEVICE"]
	target = envVars["GITGW_TARGET"]
	tamper = envVars["GITGW_TAMPER"]

	for {
		if strings.HasPrefix(s, "GITGW_TARGET=") {
			rest := strings.TrimPrefix(s, "GITGW_TARGET=")
			val, rem, found := strings.Cut(rest, " ")
			if found {
				target = val
				s = strings.TrimSpace(rem)
				continue
			}
		}
		if strings.HasPrefix(s, "GITGW_DEVICE=") {
			rest := strings.TrimPrefix(s, "GITGW_DEVICE=")
			val, rem, found := strings.Cut(rest, " ")
			if found {
				device = val
				s = strings.TrimSpace(rem)
				continue
			}
		}
		if strings.HasPrefix(s, "GITGW_TAMPER=") {
			rest := strings.TrimPrefix(s, "GITGW_TAMPER=")
			val, rem, found := strings.Cut(rest, " ")
			if found {
				tamper = val
				s = strings.TrimSpace(rem)
				continue
			}
		}
		break
	}
	return target, device, tamper, s
}

func parseTargetSpec(sshConnUser, targetSpec string) (employee, remoteUser, host, port string) {
	employee = sshConnUser
	remoteUser = "git"
	port = "22"

	spec := strings.TrimSpace(targetSpec)
	if idx := strings.IndexByte(spec, '@'); idx >= 0 {
		u := spec[:idx]
		hostPort := spec[idx+1:]
		// Optional emp+remoteUser format
		if plus := strings.IndexByte(u, '+'); plus >= 0 {
			employee = u[:plus]
			remoteUser = u[plus+1:]
		} else if u != "" {
			remoteUser = u
		}
		spec = hostPort
	}

	if h, p, err := net.SplitHostPort(spec); err == nil {
		host = h
		if p != "" {
			port = p
		}
	} else {
		host = strings.Trim(spec, "[]")
	}
	if employee == "" || employee == "git" {
		employee = ""
	}
	return
}

func validateGitCommand(cmd string) (action, repoPath string, allowed bool) {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) == 0 {
		return "", "", false
	}
	bin := filepath.Base(fields[0])
	switch bin {
	case "git-receive-pack", "git-upload-pack", "git-upload-archive", "git-lfs-authenticate":
		if len(fields) >= 2 {
			repoIdx := len(fields) - 1
			if bin == "git-lfs-authenticate" {
				repoIdx = 1
			}
			repo := strings.Trim(fields[repoIdx], `"'`)
			if !strings.HasPrefix(repo, "/") {
				repo = "/" + repo
			}
			return bin, repo, true
		}
		return bin, "/", true
	default:
		return bin, "", false
	}
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], code)
	_, _ = ch.SendRequest("exit-status", false, buf[:])
}

func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		if signer, err := ssh.ParsePrivateKey(data); err == nil {
			return signer, nil
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "GitGateway SSH Bastion Host Key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	log.Printf("[ssh-bastion] generated new Ed25519 host key at %s", path)
	return ssh.NewSignerFromKey(priv)
}

func clientIP(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

type cappedBuffer struct {
	limit     int64
	buf       bytes.Buffer
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.limit - int64(c.buf.Len())
	if rem > 0 {
		toCopy := int64(len(p))
		if toCopy > rem {
			toCopy = rem
			c.truncated = true
		}
		c.buf.Write(p[:toCopy])
	} else {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	return c.buf.Bytes()
}
