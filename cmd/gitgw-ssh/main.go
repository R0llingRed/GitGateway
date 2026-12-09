package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"gitgateway/internal/shimutil"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// gitgw-ssh is a dual-mode smart SSH shim:
// 1. Non-Git interactive/DevOps SSH (e.g. `ssh -p 22222 root@my-vps`, `scp`, `sftp`)
//    immediately delegates to the real OS ssh binary without touching GitGateway.
// 2. Git SSH commands (`git-receive-pack`, `git-upload-pack`, etc.) resolve `~/.ssh/config`
//    aliases and custom ports via `real-ssh -G` and tunnel through GitGateway SSH Bastion
//    using SSH Agent Forwarding (developer private keys never leave the PC).
func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	gatewayAddr := os.Getenv("GITGW_SSH_SERVER")
	if gatewayAddr == "" {
		gatewayAddr = "127.0.0.1:2222"
	}
	bypassCSV := os.Getenv("GITGW_BYPASS_HOSTS")
	deviceID := os.Getenv("GITGW_DEVICE")
	if deviceID == "" {
		deviceID = defaultDeviceID()
	}
	tamper := os.Getenv("GITGW_TAMPER")

	var (
		port       = ""
		loginUser  = ""
		configFile = ""
		cliKeys    []string
		optArgs    []string
		positional []string
		cleanOrig  []string
	)

	// OpenSSH flags that consume a separate argument
	valueFlags := map[string]bool{
		"-b": true, "-c": true, "-D": true, "-E": true, "-e": true,
		"-F": true, "-I": true, "-i": true, "-J": true, "-L": true,
		"-l": true, "-m": true, "-O": true, "-o": true, "-p": true,
		"-Q": true, "-R": true, "-S": true, "-W": true, "-w": true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--gateway" && i+1 < len(args):
			gatewayAddr = args[i+1]
			i++
			continue
		case strings.HasPrefix(a, "--gateway="):
			gatewayAddr = strings.TrimPrefix(a, "--gateway=")
			continue
		}

		cleanOrig = append(cleanOrig, a)
		switch {
		case a == "-p" && i+1 < len(args):
			port = args[i+1]
			optArgs = append(optArgs, a, args[i+1])
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case strings.HasPrefix(a, "-p") && len(a) > 2:
			port = a[2:]
			optArgs = append(optArgs, a)
		case a == "-l" && i+1 < len(args):
			loginUser = args[i+1]
			optArgs = append(optArgs, a, args[i+1])
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case a == "-F" && i+1 < len(args):
			configFile = args[i+1]
			optArgs = append(optArgs, a, args[i+1])
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case strings.HasPrefix(a, "-F") && len(a) > 2:
			configFile = a[2:]
			optArgs = append(optArgs, a)
		case a == "-i" && i+1 < len(args):
			cliKeys = append(cliKeys, args[i+1])
			optArgs = append(optArgs, a, args[i+1])
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case strings.HasPrefix(a, "-i") && len(a) > 2:
			cliKeys = append(cliKeys, a[2:])
			optArgs = append(optArgs, a)
		case a == "-o" && i+1 < len(args):
			optArgs = append(optArgs, a, args[i+1])
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case valueFlags[a] && i+1 < len(args):
			cleanOrig = append(cleanOrig, args[i+1])
			i++
		case strings.HasPrefix(a, "-"):
			// single flag such as -4, -6, -T, -N, -G, -v
		default:
			positional = append(positional, a)
		}
	}

	// Only intercept actual Git SSH transport commands.
	// Any normal interactive SSH / SCP / SFTP / DevOps command passes straight through to real ssh.
	if len(positional) < 2 || !isGitSSHCommand(strings.Join(positional[1:], " ")) {
		return execRealSSH(cleanOrig)
	}

	targetHostSpec := positional[0]
	gitCmd := strings.Join(positional[1:], " ")

	remoteUser := ""
	hostAlias := targetHostSpec
	if at := strings.IndexByte(targetHostSpec, '@'); at >= 0 {
		remoteUser = targetHostSpec[:at]
		hostAlias = targetHostSpec[at+1:]
	}
	if h, p, err := net.SplitHostPort(hostAlias); err == nil {
		hostAlias = h
		if port == "" && p != "" {
			port = p
		}
	}

	// Resolve ~/.ssh/config alias, custom Port, HostName, User, IdentityFile, and proxy tamper directives via `real-ssh -G`.
	resolved := resolveWithSSHConfig(optArgs, configFile, targetHostSpec)
	hostOnly := hostAlias
	if resolved.HostName != "" {
		hostOnly = resolved.HostName
	}
	if port == "" {
		if resolved.Port != "" {
			port = resolved.Port
		} else {
			port = "22"
		}
	}
	if remoteUser == "" {
		if loginUser != "" {
			remoteUser = loginUser
		} else if resolved.User != "" {
			remoteUser = resolved.User
		} else {
			remoteUser = "git"
		}
	}
	if resolved.ProxyTamper != "" {
		if tamper != "" {
			tamper += ";" + resolved.ProxyTamper
		} else {
			tamper = resolved.ProxyTamper
		}
	}

	// Internal bypass check (both original alias and resolved real hostname) -> execute real ssh directly.
	if matchesBypass(hostAlias, bypassCSV) || matchesBypass(hostOnly, bypassCSV) {
		return execRealSSH(cleanOrig)
	}

	ag, cleanup := buildAgent(cliKeys, resolved.IdentityFiles)
	defer cleanup()

	empUser := localUsername()
	clientCfg := &ssh.ClientConfig{
		User:            empUser,
		Auth:            []ssh.AuthMethod{},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	conn, err := ssh.Dial("tcp", gatewayAddr, clientCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-ssh: failed to dial gateway %s: %v\n", gatewayAddr, err)
		return 255
	}
	defer conn.Close()

	if err := agent.ForwardToAgent(conn, ag); err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-ssh: agent forward setup failed: %v\n", err)
		return 255
	}

	sess, err := conn.NewSession()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-ssh: new session failed: %v\n", err)
		return 255
	}
	defer sess.Close()

	if err := agent.RequestAgentForwarding(sess); err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-ssh: agent request failed: %v\n", err)
		return 255
	}

	if gp := os.Getenv("GIT_PROTOCOL"); gp != "" {
		_ = sess.Setenv("GIT_PROTOCOL", gp)
	}
	_ = sess.Setenv("GITGW_TARGET", remoteUser+"@"+net.JoinHostPort(hostOnly, port))
	_ = sess.Setenv("GITGW_DEVICE", deviceID)
	if tamper != "" {
		_ = sess.Setenv("GITGW_TAMPER", tamper)
	}

	sess.Stdin = os.Stdin
	sess.Stdout = os.Stdout
	sess.Stderr = os.Stderr

	if err := sess.Run(gitCmd); err != nil {
		if exitErr, ok := err.(*ssh.ExitError); ok {
			return exitErr.ExitStatus()
		}
		fmt.Fprintf(os.Stderr, "gitgw-ssh: session error: %v\n", err)
		return 255
	}
	return 0
}

type resolvedSSHConfig struct {
	HostName      string
	Port          string
	User          string
	IdentityFiles []string
	ProxyTamper   string
}

func resolveWithSSHConfig(optArgs []string, configFile, targetHostSpec string) resolvedSSHConfig {
	var out resolvedSSHConfig
	realSSH, err := shimutil.ResolveRealBinary("GITGW_REAL_SSH", "ssh")
	if err != nil {
		return out
	}

	gArgs := []string{"-G"}
	gArgs = append(gArgs, optArgs...)
	if configFile == "" {
		// Standard ssh -G automatically reads ~/.ssh/config and /etc/ssh/ssh_config
	}
	gArgs = append(gArgs, targetHostSpec)

	raw, err := exec.Command(realSSH, gArgs...).Output()
	if err != nil {
		return out
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "hostname":
			out.HostName = v
		case "port":
			out.Port = v
		case "user":
			out.User = v
		case "identityfile":
			out.IdentityFiles = append(out.IdentityFiles, expandTilde(v))
		case "proxyjump":
			if v != "" && !strings.EqualFold(v, "none") {
				out.ProxyTamper = "ssh_config:ProxyJump=" + v
			}
		case "proxycommand":
			if v != "" && !strings.EqualFold(v, "none") {
				out.ProxyTamper = "ssh_config:ProxyCommand"
			}
		}
	}
	return out
}

func isGitSSHCommand(cmd string) bool {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) == 0 {
		return false
	}
	bin := filepath.Base(strings.Trim(fields[0], `"'`))
	switch bin {
	case "git-receive-pack", "git-upload-pack", "git-upload-archive", "git-lfs-authenticate":
		return true
	default:
		return false
	}
}

func buildAgent(cliKeys, configKeys []string) (agent.Agent, func()) {
	// If no explicit -i was passed and SSH_AUTH_SOCK is available with keys, always forward it
	// so passphrase-protected keys, hardware tokens, and macOS Keychain keys work transparently.
	if len(cliKeys) == 0 {
		if ag, cl, ok := dialSSHSockAgent(); ok {
			return ag, cl
		}
	}

	keyring := agent.NewKeyring()
	candidates := append([]string(nil), cliKeys...)
	candidates = append(candidates, configKeys...)
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".ssh", "id_ed25519"),
			filepath.Join(home, ".ssh", "id_rsa"),
			filepath.Join(home, ".ssh", "id_ecdsa"),
		)
	}

	seen := map[string]bool{}
	loaded := 0
	for _, p := range candidates {
		p = expandTilde(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		key, err := ssh.ParseRawPrivateKey(data)
		if err != nil {
			continue
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: key, Comment: p}); err == nil {
			loaded++
		}
	}

	// Fallback to SSH_AUTH_SOCK if explicit -i pointed to a passphrase-protected key already in agent.
	if loaded == 0 {
		if ag, cl, ok := dialSSHSockAgent(); ok {
			return ag, cl
		}
	}

	return keyring, func() {}
}

func dialSSHSockAgent() (agent.Agent, func(), bool) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, false
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, false
	}
	ag := agent.NewClient(c)
	signers, err := ag.Signers()
	if err != nil || len(signers) == 0 {
		_ = c.Close()
		return nil, nil, false
	}
	return ag, func() { _ = c.Close() }, true
}

func execRealSSH(args []string) int {
	realSSH, err := shimutil.ResolveRealBinary("GITGW_REAL_SSH", "ssh")
	if err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-ssh: %v\n", err)
		return 255
	}
	cmd := exec.Command(realSSH, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 255
	}
	return 0
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func matchesBypass(host, bypassCSV string) bool {
	if bypassCSV == "" {
		return false
	}
	h := strings.ToLower(host)
	for _, pat := range strings.Split(bypassCSV, ",") {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(h, suffix) {
				return true
			}
		} else if h == p {
			return true
		}
	}
	return false
}

func defaultDeviceID() string {
	host, _ := os.Hostname()
	u := localUsername()
	if host != "" && u != "" {
		return host + "/" + u
	}
	return host + u
}

func localUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return os.Getenv("USERNAME")
}
