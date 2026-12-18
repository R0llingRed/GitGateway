package dlp

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"gitgateway/internal/gitpack"
	"gitgateway/internal/model"
)

// Engine evaluates unpacked Git push payloads against DLP rules, repository fingerprints, and whitelists.
type Engine struct {
	corpDomains []string
}

// NewEngine creates a DLP evaluation engine.
func NewEngine(corpDomains []string) *Engine {
	return &Engine{corpDomains: corpDomains}
}

// EvaluationResult contains computed findings, risk score, and overall risk level.
type EvaluationResult struct {
	RiskLevel string
	RiskScore int
	Findings  []model.Finding
}

// Evaluate inspects push metadata and parsed packfile contents.
func (e *Engine) Evaluate(
	targetHost, repoPath, targetURL string,
	parsed *gitpack.ParsedPush,
	rules []model.DLPRule,
	fingerprints []model.RepoFingerprint,
	whitelists []model.WhitelistEntry,
) EvaluationResult {
	var findings []model.Finding
	seen := make(map[string]bool)

	addFinding := func(f model.Finding) {
		key := f.RuleName + "|" + f.Target + "|" + f.Evidence
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	hostOnly := stripPort(targetHost)
	if ip := net.ParseIP(hostOnly); ip != nil && !ip.IsLoopback() {
		addFinding(model.Finding{
			RuleName: "向裸 IP 地址推送代码（疑似自建私服）",
			Category: model.CatAnomaly,
			Severity: model.RiskHigh,
			Target:   targetURL,
			Evidence: "目标主机为裸 IP: " + hostOnly,
		})
	} else if ip != nil && ip.IsLoopback() {
		// In sandbox/local testing against 127.0.0.1, still check if approved repo; if not, flag medium.
		if !isApprovedRepo(targetHost, repoPath, targetURL, whitelists) {
			addFinding(model.Finding{
				RuleName: "未报备外部代码仓库推送",
				Category: model.CatAnomaly,
				Severity: model.RiskMedium,
				Target:   targetURL,
				Evidence: "仓库未在 APPROVED_REPO 白名单中",
			})
		}
	} else if !isApprovedRepo(targetHost, repoPath, targetURL, whitelists) {
		addFinding(model.Finding{
			RuleName: "未报备外部代码仓库推送",
			Category: model.CatAnomaly,
			Severity: model.RiskMedium,
			Target:   targetURL,
			Evidence: "仓库未在 APPROVED_REPO 白名单中",
		})
	}

	if parsed == nil {
		return finalize(findings)
	}

	// Build corporate email domain set from config + enabled EMAIL_DOMAIN rules.
	emailDomains := make([]string, 0, len(e.corpDomains))
	emailDomains = append(emailDomains, e.corpDomains...)
	var emailRule *model.DLPRule
	for i := range rules {
		r := &rules[i]
		if !r.Enabled {
			continue
		}
		if r.PatternType == model.PatternEmailDomain {
			emailRule = r
			for _, p := range strings.Split(r.Pattern, ",") {
				d := strings.TrimSpace(strings.ToLower(p))
				if d != "" {
					emailDomains = append(emailDomains, d)
				}
			}
		}
	}

	// 1. Check Commit SHA Fingerprints & Corporate Emails.
	fpByHash := make(map[string]model.RepoFingerprint)
	var fpPathMarkers []model.RepoFingerprint
	for _, fp := range fingerprints {
		if fp.CommitHash != "" {
			fpByHash[strings.ToLower(fp.CommitHash)] = fp
		}
		if fp.PathMarker != "" {
			fpPathMarkers = append(fpPathMarkers, fp)
		}
	}

	for _, c := range parsed.Commits {
		checkHash := func(sha, role string) {
			if fp, ok := fpByHash[strings.ToLower(sha)]; ok {
				addFinding(model.Finding{
					RuleName: "命中企业内部核心仓库 Commit 历史指纹",
					Category: model.CatRepoFingerprint,
					Severity: model.RiskCritical,
					Target:   fmt.Sprintf("Commit %s (%s)", shortSHA(c.Hash), role),
					Evidence: fmt.Sprintf("匹配内部仓库 [%s] 指纹 %s", fp.RepoName, shortSHA(sha)),
				})
			}
		}
		checkHash(c.Hash, "commit")
		for _, p := range c.Parents {
			checkHash(p, "parent")
		}

		// Corporate email detection
		if emailRule == nil || emailRule.Enabled {
			for _, em := range []string{c.AuthorEmail, c.CommitterEmail} {
				if matchedDomain := matchEmailDomain(em, emailDomains); matchedDomain != "" {
					rID := int64(0)
					rName := "企业邮箱域名提交记录"
					sev := model.RiskHigh
					if emailRule != nil {
						rID = emailRule.ID
						rName = emailRule.Name
						sev = emailRule.Severity
					}
					addFinding(model.Finding{
						RuleID:   rID,
						RuleName: rName,
						Category: model.CatCorpIdentity,
						Severity: sev,
						Target:   "Commit " + shortSHA(c.Hash),
						Evidence: fmt.Sprintf("内部邮箱 %s (@%s) 出现在外部推送记录中", em, matchedDomain),
					})
				}
			}
		}
	}

	// 2. Compile enabled content/filename rules.
	type compiledRule struct {
		rule model.DLPRule
		re   *regexp.Regexp
	}
	var fileRules, contentRules []compiledRule
	for _, r := range rules {
		if !r.Enabled || r.PatternType == model.PatternEmailDomain {
			continue
		}
		switch r.PatternType {
		case model.PatternFilename:
			if re, err := regexp.Compile(r.Pattern); err == nil {
				fileRules = append(fileRules, compiledRule{rule: r, re: re})
			}
		case model.PatternRegex:
			if re, err := regexp.Compile(r.Pattern); err == nil {
				contentRules = append(contentRules, compiledRule{rule: r, re: re})
			}
		case model.PatternKeyword:
			escaped := regexp.QuoteMeta(r.Pattern)
			if re, err := regexp.Compile("(?i)" + escaped); err == nil {
				contentRules = append(contentRules, compiledRule{rule: r, re: re})
			}
		}
	}

	// 3. Scan unpacked files and path markers.
	for _, f := range parsed.Files {
		for _, fp := range fpPathMarkers {
			if strings.Contains(f.Path, fp.PathMarker) || (f.FullText != "" && strings.Contains(f.FullText, fp.PathMarker)) {
				addFinding(model.Finding{
					RuleName: "命中企业内部仓库代码标识",
					Category: model.CatRepoFingerprint,
					Severity: model.RiskCritical,
					Target:   f.Path,
					Evidence: fmt.Sprintf("包含内部仓库 [%s] 路径/包标识: %s", fp.RepoName, fp.PathMarker),
				})
			}
		}

		for _, fr := range fileRules {
			if fr.re.MatchString(f.Path) {
				addFinding(model.Finding{
					RuleID:   fr.rule.ID,
					RuleName: fr.rule.Name,
					Category: fr.rule.Category,
					Severity: fr.rule.Severity,
					Target:   f.Path,
					Evidence: "敏感文件名匹配: " + f.Path,
				})
			}
		}

		scanBody := f.FullText
		if scanBody == "" {
			scanBody = f.Snippet
		}
		if scanBody != "" {
			for _, cr := range contentRules {
				if loc := cr.re.FindString(scanBody); loc != "" {
					addFinding(model.Finding{
						RuleID:   cr.rule.ID,
						RuleName: cr.rule.Name,
						Category: cr.rule.Category,
						Severity: cr.rule.Severity,
						Target:   f.Path,
						Evidence: maskSecret(loc),
					})
				}
			}
		}
	}

	// Also scan commit messages for secret/keyword rules.
	for _, c := range parsed.Commits {
		if c.Message == "" {
			continue
		}
		for _, cr := range contentRules {
			if loc := cr.re.FindString(c.Message); loc != "" {
				addFinding(model.Finding{
					RuleID:   cr.rule.ID,
					RuleName: cr.rule.Name,
					Category: cr.rule.Category,
					Severity: cr.rule.Severity,
					Target:   "Commit Message " + shortSHA(c.Hash),
					Evidence: maskSecret(loc),
				})
			}
		}
	}

	return finalize(findings)
}

// ClassifyDestination evaluates whether a push destination is a personal self-hosted GitLab/Gitea
// (bare IP, custom non-standard SSH/HTTP port, or unknown domain) and whether it should be blocked.
func ClassifyDestination(
	protocol, scheme, targetHost, targetPort, repoPath, targetURL string,
	guard model.SelfHostedGuardSettings,
	whitelists []model.WhitelistEntry,
) (shouldBlock bool, reasons []string, findings []model.Finding) {
	if !guard.Enabled {
		return false, nil, nil
	}

	hostOnly := strings.ToLower(stripPort(targetHost))
	port := strings.TrimSpace(targetPort)
	if port == "" {
		if _, p, err := net.SplitHostPort(targetHost); err == nil {
			port = p
		}
	}

	// 1. Check trusted internal hosts, passthrough hosts, and explicitly approved repos.
	for _, w := range whitelists {
		if w.EntryType == model.WhitelistInternalHost || w.EntryType == model.WhitelistPassthroughHost {
			if MatchHostOrHostPort(hostOnly, port, w.Value) {
				return false, nil, nil
			}
		}
	}
	if isApprovedRepo(targetHost, repoPath, targetURL, whitelists) {
		return false, nil, nil
	}

	knownSaaS := isKnownSaaSHost(hostOnly, port, whitelists)
	isBareIP := net.ParseIP(hostOnly) != nil

	var matched []string
	if guard.BlockBareIP && isBareIP && !knownSaaS {
		matched = append(matched, fmt.Sprintf("目标为裸 IP 地址 (%s)", hostOnly))
	}
	if guard.BlockCustomSSHPort && protocol == model.ProtocolSSH && port != "" && port != "22" {
		if !(port == "443" && knownSaaS) && !knownSaaS {
			matched = append(matched, fmt.Sprintf("使用自定义非标 SSH 端口 (:%s)", port))
		}
	}
	if guard.BlockCustomHTTPPort && (protocol == model.ProtocolHTTPS || protocol == model.ProtocolGitLFS) {
		if !knownSaaS && (strings.EqualFold(scheme, "http") || (port != "" && port != "443" && port != "80")) {
			matched = append(matched, fmt.Sprintf("使用非标 HTTP/HTTPS 端口或明文协议 (%s://%s:%s)", scheme, hostOnly, port))
		}
	}
	if guard.BlockUnknownDomain && !isBareIP && !knownSaaS {
		matched = append(matched, fmt.Sprintf("目标域名 (%s) 非已知公共托管平台或企业报备域名", hostOnly))
	}

	if len(matched) == 0 {
		return false, nil, nil
	}

	sev := model.RiskHigh
	title := "疑似个人自建 GitLab / 未授权私服推送"
	if guard.Action == model.ActionBlock {
		shouldBlock = true
		sev = model.RiskCritical
		title = "拦截个人自建 GitLab / 未授权私服推送"
	}

	findings = append(findings, model.Finding{
		RuleName: title,
		Category: model.CatAnomaly,
		Severity: sev,
		Target:   targetURL,
		Evidence: strings.Join(matched, "；"),
	})
	return shouldBlock, matched, findings
}

func isKnownSaaSHost(hostOnly, port string, whitelists []model.WhitelistEntry) bool {
	for _, w := range whitelists {
		if w.EntryType == model.WhitelistKnownSaaSHost {
			if MatchHostOrHostPort(hostOnly, port, w.Value) {
				return true
			}
		}
	}
	return false
}

// MatchHostOrHostPort checks a host (and optional :port in pattern) against a wildcard or exact host pattern.
func MatchHostOrHostPort(hostOnly, port, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if ph, pp, err := net.SplitHostPort(p); err == nil && pp != "" {
		return MatchHostPattern(hostOnly, ph) && port == pp
	}
	return MatchHostPattern(hostOnly, p)
}

// MatchHostPattern checks wildcard patterns such as *.corp.internal or exact host matches.
func MatchHostPattern(host, pattern string) bool {
	h := normalizeHost(stripPort(host))
	p := normalizeHost(stripPort(strings.TrimSpace(pattern)))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".corp.internal"
		return strings.HasSuffix(h, suffix) && len(h) > len(suffix)
	}
	return h == p
}

func isApprovedRepo(host, repoPath, targetURL string, whitelists []model.WhitelistEntry) bool {
	req := parseRepoIdentity(host, repoPath, targetURL)
	if req.host == "" {
		return false
	}

	for _, w := range whitelists {
		switch w.EntryType {
		case model.WhitelistInternalHost:
			if MatchHostOrHostPort(req.host, req.rawPort, w.Value) {
				return true
			}
		case model.WhitelistApprovedRepo:
			pat, ok := parseApprovedRepoPattern(w.Value, req.scheme)
			if !ok {
				continue
			}
			if pat.host != req.host || pat.port != req.port {
				continue
			}
			if pat.wildcardPrefix != "" {
				if strings.HasPrefix(req.path, pat.wildcardPrefix) && len(req.path) > len(pat.wildcardPrefix) {
					return true
				}
				continue
			}
			if pat.path == req.path {
				return true
			}
		}
	}
	return false
}

type repoIdentity struct {
	scheme  string
	host    string
	port    string // normalized (default port for scheme becomes "")
	rawPort string // unnormalized port if present
	path    string // normalized: no leading/trailing '/', no trailing '.git', case-preserved
}

type approvedRepoPattern struct {
	host           string
	port           string
	path           string
	wildcardPrefix string // non-empty when pattern ends with "/*" (e.g. "org/")
}

func parseRepoIdentity(host, repoPath, targetURL string) repoIdentity {
	var scheme, hp, p string
	if targetURL != "" {
		if u, err := url.Parse(targetURL); err == nil && u.Host != "" {
			scheme = strings.ToLower(u.Scheme)
			hp = u.Host
			p = u.Path
		}
	}
	if hp == "" {
		hp = host
	}
	if strings.TrimSpace(repoPath) != "" {
		p = repoPath
	}

	h, rawPort := splitHostAndPort(hp)
	return repoIdentity{
		scheme:  scheme,
		host:    normalizeHost(h),
		port:    normalizeRepoPort(scheme, rawPort),
		rawPort: rawPort,
		path:    normalizeRepoPath(p),
	}
}

func parseApprovedRepoPattern(raw, reqScheme string) (approvedRepoPattern, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return approvedRepoPattern{}, false
	}

	scheme := ""
	lower := strings.ToLower(s)
	for _, prefix := range []string{"https://", "http://", "ssh://"} {
		if strings.HasPrefix(lower, prefix) {
			scheme = strings.TrimSuffix(prefix, "://")
			break
		}
	}
	toParse := s
	if scheme == "" {
		toParse = "https://" + s
	}
	u, err := url.Parse(toParse)
	if err != nil || u.Host == "" {
		return approvedRepoPattern{}, false
	}

	h, port := splitHostAndPort(u.Host)
	normHost := normalizeHost(h)
	portScheme := scheme
	if portScheme == "" {
		portScheme = reqScheme
	}
	normPort := normalizeRepoPort(portScheme, port)

	normPath := normalizeRepoPath(u.Path)
	if normHost == "" || normPath == "" {
		return approvedRepoPattern{}, false
	}

	pat := approvedRepoPattern{
		host: normHost,
		port: normPort,
		path: normPath,
	}
	if strings.HasSuffix(normPath, "/*") {
		pat.wildcardPrefix = strings.TrimSuffix(normPath, "*")
	}
	return pat, true
}

func splitHostAndPort(hp string) (string, string) {
	hp = strings.TrimSpace(hp)
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return h, p
	}
	return strings.Trim(hp, "[]"), ""
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func normalizeRepoPort(scheme, port string) string {
	port = strings.TrimSpace(port)
	if port == "" {
		return ""
	}
	switch strings.ToLower(scheme) {
	case "https":
		if port == "443" {
			return ""
		}
	case "http":
		if port == "80" {
			return ""
		}
	case "ssh":
		if port == "22" {
			return ""
		}
	}
	return port
}

func normalizeRepoPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSuffix(p, "/")
	p = strings.TrimSuffix(p, ".git")
	return strings.TrimSuffix(p, "/")
}

func matchEmailDomain(email string, domains []string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return ""
	}
	dom := strings.ToLower(strings.TrimSpace(email[at+1:]))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && (dom == d || strings.HasSuffix(dom, "."+d)) {
			return d
		}
	}
	return ""
}

func finalize(findings []model.Finding) EvaluationResult {
	if findings == nil {
		findings = make([]model.Finding, 0)
	}
	maxRank := 0
	score := 0
	for _, f := range findings {
		r := SeverityRank(f.Severity)
		if r > maxRank {
			maxRank = r
		}
		score += r * 20
	}
	if score > 100 {
		score = 100
	}
	return EvaluationResult{
		RiskLevel: rankToSeverity(maxRank),
		RiskScore: score,
		Findings:  findings,
	}
}

// SeverityRank returns numeric order for severities.
func SeverityRank(sev string) int {
	switch strings.ToUpper(sev) {
	case model.RiskCritical:
		return 4
	case model.RiskHigh:
		return 3
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 1
	default:
		return 0
	}
}

func rankToSeverity(r int) string {
	switch r {
	case 4:
		return model.RiskCritical
	case 3:
		return model.RiskHigh
	case 2:
		return model.RiskMedium
	case 1:
		return model.RiskLow
	default:
		return model.RiskClean
	}
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

func maskSecret(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	if len(s) > 12 && !strings.Contains(s, "-----BEGIN") {
		return s[:6] + "****" + s[len(s)-4:]
	}
	return s
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
