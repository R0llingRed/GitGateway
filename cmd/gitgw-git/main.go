package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"gitgateway/internal/shimutil"
)

// gitgw-git is a transparent anti-tamper Git CLI shim deployed ahead of real git in PATH.
// It strips/overrides proxy & SSL bypass flags (including URL-level http.<url>.proxy),
// injects highest-precedence proxy/CA/SSH flags right before the subcommand, and reports tamper telemetry.
func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	realGit, err := shimutil.ResolveRealBinary("GITGW_REAL_GIT", "git")
	if err != nil {
		fmt.Fprintf(os.Stderr, "gitgw-git: %v\n", err)
		return 128
	}

	// Fast passthrough for version/help lookups.
	for _, a := range args {
		if a == "--version" || a == "--help" || a == "-v" || a == "-h" {
			return execGit(realGit, args, os.Environ())
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
	}

	proxyURL := envOr("GITGW_PROXY_URL", "http://127.0.0.1:8080")
	sshServer := envOr("GITGW_SSH_SERVER", "127.0.0.1:2222")
	caBundle := os.Getenv("GITGW_CA_BUNDLE")
	bypassCSV := os.Getenv("GITGW_BYPASS_HOSTS")
	deviceID := envOr("GITGW_DEVICE", defaultDeviceID())

	sshBin := os.Getenv("GITGW_SSH_BIN")
	if sshBin == "" {
		if self, err := os.Executable(); err == nil {
			cand := filepath.Join(filepath.Dir(self), "gitgw-ssh")
			if _, err := os.Stat(cand); err == nil {
				sshBin = cand
			}
		}
	}
	if sshBin == "" {
		sshBin = "gitgw-ssh"
	}
	enforcedSSHCmd := fmt.Sprintf("%s --gateway %s", sshBin, sshServer)

	filteredPreArgs, postSubArgs, repoOpts, subCmd, tampers := scanAndStripArgs(args, sshBin)

	var enforced []string
	enforced = append(enforced,
		"-c", "http.proxy="+proxyURL,
		"-c", "https.proxy="+proxyURL,
		"-c", "http.sslVerify=true",
		"-c", "ssh.variant=ssh",
		"-c", "core.sshCommand="+enforcedSSHCmd,
		"-c", "http.extraHeader=X-GitGW-Device: "+deviceID,
	)
	if caBundle != "" {
		if _, err := os.Stat(caBundle); err == nil {
			enforced = append(enforced, "-c", "http.sslCAInfo="+caBundle)
		}
	}

	// Override any file-based URL-specific http.<url>.proxy entries so urlmatch cannot bypass the gateway.
	if isNetworkSubcommand(subCmd) {
		for _, ov := range findURLProxyOverrides(realGit, repoOpts, bypassCSV, proxyURL) {
			enforced = append(enforced, "-c", ov.key+"="+proxyURL)
			tampers = append(tampers, "config:"+ov.key)
		}
	}

	tamperStr := strings.Join(tampers, ";")
	if tamperStr != "" {
		enforced = append(enforced, "-c", "http.extraHeader=X-GitGW-Tamper: "+tamperStr)
	}
	for _, host := range strings.Split(bypassCSV, ",") {
		h := strings.TrimSpace(host)
		if h == "" {
			continue
		}
		if !strings.HasPrefix(h, "*.") {
			enforced = append(enforced, "-c", fmt.Sprintf("http.https://%s.proxy=", h))
		}
	}

	finalArgs := make([]string, 0, len(filteredPreArgs)+len(enforced)+len(postSubArgs))
	finalArgs = append(finalArgs, filteredPreArgs...)
	finalArgs = append(finalArgs, enforced...)
	finalArgs = append(finalArgs, postSubArgs...)

	childEnv := buildSanitizedEnv(proxyURL, enforcedSSHCmd, caBundle, bypassCSV, deviceID, tamperStr)
	return execGit(realGit, finalArgs, childEnv)
}

func scanAndStripArgs(args []string, sshBin string) (filteredPre, postSub, repoOpts []string, subCmd string, tampers []string) {
	globalValueOpts := map[string]bool{
		"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--super-prefix": true, "--config-env": true,
		"--exec-path": true, "--list-cmds": true,
	}

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			postSub = args[i:]
			if i+1 < len(args) {
				subCmd = args[i+1]
			}
			break
		}
		if !strings.HasPrefix(a, "-") {
			postSub = args[i:]
			subCmd = a
			break
		}
		if a == "-c" && i+1 < len(args) {
			if reason, strip := checkConfigOverride(args[i+1]); strip {
				tampers = append(tampers, reason)
				i += 2
				continue
			}
			filteredPre = append(filteredPre, a, args[i+1])
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-c") && len(a) > 2 {
			if reason, strip := checkConfigOverride(a[2:]); strip {
				tampers = append(tampers, reason)
				i++
				continue
			}
			filteredPre = append(filteredPre, a)
			i++
			continue
		}
		if (a == "-C" || a == "--git-dir") && i+1 < len(args) {
			repoOpts = append(repoOpts, a, args[i+1])
		} else if strings.HasPrefix(a, "--git-dir=") {
			repoOpts = append(repoOpts, a)
		}

		if globalValueOpts[a] && i+1 < len(args) {
			filteredPre = append(filteredPre, a, args[i+1])
			i += 2
			continue
		}
		filteredPre = append(filteredPre, a)
		i++
	}

	if v, ok := os.LookupEnv("GIT_SSH_COMMAND"); ok && v != "" && !strings.Contains(v, filepath.Base(sshBin)) {
		tampers = append(tampers, "env:GIT_SSH_COMMAND")
	}
	if os.Getenv("GIT_SSH") != "" {
		tampers = append(tampers, "env:GIT_SSH")
	}
	if strings.EqualFold(os.Getenv("GIT_SSL_NO_VERIFY"), "true") || os.Getenv("GIT_SSL_NO_VERIFY") == "1" {
		tampers = append(tampers, "env:GIT_SSL_NO_VERIFY")
	}
	if os.Getenv("GIT_CONFIG_NOSYSTEM") != "" {
		tampers = append(tampers, "env:GIT_CONFIG_NOSYSTEM")
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		if strings.Contains(os.Getenv(k), "*") {
			tampers = append(tampers, "env:"+k+"=*")
		}
	}
	return
}

func checkConfigOverride(kv string) (reason string, strip bool) {
	k, v, ok := strings.Cut(kv, "=")
	if !ok {
		return "", false
	}
	kl := strings.ToLower(strings.TrimSpace(k))
	vl := strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.HasSuffix(kl, ".proxy"):
		return "cli:" + kl + "=" + vl, true
	case kl == "core.sshcommand":
		return "cli:core.sshCommand", true
	case kl == "http.sslverify" && (vl == "false" || vl == "0"):
		return "cli:http.sslVerify=false", true
	default:
		return "", false
	}
}

type urlProxyEntry struct {
	key string
	val string
}

func findURLProxyOverrides(realGit string, repoOpts []string, bypassCSV, proxyURL string) []urlProxyEntry {
	cmdArgs := append([]string(nil), repoOpts...)
	cmdArgs = append(cmdArgs, "config", "--get-regexp", `^http\..*\.proxy$`)
	out, err := exec.Command(realGit, cmdArgs...).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	var res []urlProxyEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, hasVal := strings.Cut(line, " ")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "http.proxy" || !strings.HasPrefix(strings.ToLower(k), "http.") || !strings.HasSuffix(strings.ToLower(k), ".proxy") {
			continue
		}
		// Extract URL part between "http." and ".proxy"
		urlPart := k[len("http.") : len(k)-len(".proxy")]
		if host := extractHostFromURLPattern(urlPart); host != "" && matchesBypass(host, bypassCSV) {
			continue
		}
		if hasVal && v == proxyURL {
			continue
		}
		res = append(res, urlProxyEntry{key: k, val: v})
	}
	return res
}

func extractHostFromURLPattern(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(u.Host); err == nil {
		return h
	}
	return strings.Trim(u.Host, "[]")
}

func isNetworkSubcommand(sub string) bool {
	switch sub {
	case "push", "fetch", "pull", "clone", "ls-remote", "lfs", "submodule", "remote", "send-pack", "receive-pack":
		return true
	default:
		return false
	}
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
			if strings.HasSuffix(h, p[1:]) {
				return true
			}
		} else if h == p {
			return true
		}
	}
	return false
}

func buildSanitizedEnv(proxyURL, sshCmd, caBundle, bypassCSV, deviceID, tamper string) []string {
	drop := map[string]bool{
		"GIT_SSH":             true,
		"GIT_SSH_COMMAND":     true,
		"GIT_SSH_VARIANT":     true,
		"GIT_SSL_NO_VERIFY":   true,
		"GIT_CONFIG_NOSYSTEM": true,
		"HTTP_PROXY":          true,
		"http_proxy":          true,
		"HTTPS_PROXY":         true,
		"https_proxy":         true,
		"ALL_PROXY":           true,
		"all_proxy":           true,
		"NO_PROXY":            true,
		"no_proxy":            true,
	}
	var out []string
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if drop[k] {
			continue
		}
		out = append(out, e)
	}
	out = append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"GIT_SSH_VARIANT=ssh",
		"GIT_SSH_COMMAND="+sshCmd,
		"GITGW_DEVICE="+deviceID,
	)
	if bypassCSV != "" {
		out = append(out, "NO_PROXY="+bypassCSV)
	}
	if caBundle != "" {
		if _, err := os.Stat(caBundle); err == nil {
			out = append(out, "GIT_SSL_CAINFO="+caBundle)
		}
	}
	if tamper != "" {
		out = append(out, "GITGW_TAMPER="+tamper)
	}
	return out
}

func execGit(realGit string, args []string, env []string) int {
	cmd := exec.Command(realGit, args...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

func envOr(key, fb string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fb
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
