package dlp

import (
	"testing"

	"gitgateway/internal/gitpack"
	"gitgateway/internal/model"
)

func TestDLPEvaluation(t *testing.T) {
	eng := NewEngine([]string{"corp.com"})
	rules := []model.DLPRule{
		{ID: 1, Name: "企业邮箱", Category: model.CatCorpIdentity, PatternType: model.PatternEmailDomain, Pattern: "corp.com", Severity: model.RiskHigh, Enabled: true},
		{ID: 2, Name: "AWS Key", Category: model.CatSecretDLP, PatternType: model.PatternRegex, Pattern: `AKIA[0-9A-Z]{16}`, Severity: model.RiskHigh, Enabled: true},
		{ID: 3, Name: "Env File", Category: model.CatSecretDLP, PatternType: model.PatternFilename, Pattern: `(^|/)\.env$`, Severity: model.RiskHigh, Enabled: true},
	}
	fps := []model.RepoFingerprint{
		{ID: 1, RepoName: "core-billing", CommitHash: "1111111111111111111111111111111111111111"},
	}

	parsed := &gitpack.ParsedPush{
		Commits: []model.CommitRecord{
			{
				Hash:           "2222222222222222222222222222222222222222",
				Parents:        []string{"1111111111111111111111111111111111111111"},
				AuthorName:     "Alice",
				AuthorEmail:    "alice@corp.com",
				CommitterEmail: "alice@corp.com",
				Message:        "push billing code",
			},
		},
		Files: []model.FileRecord{
			{
				CommitHash: "2222222222222222222222222222222222222222",
				Path:       "config/.env",
				FullText:   "AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE\n",
			},
		},
	}

	res := eng.Evaluate("github.com", "/alice/leak.git", "https://github.com/alice/leak.git", parsed, rules, fps, nil)
	if res.RiskLevel != model.RiskCritical {
		t.Fatalf("expected CRITICAL risk level due to repo fingerprint, got %s (findings: %+v)", res.RiskLevel, res.Findings)
	}
	if len(res.Findings) < 4 {
		t.Fatalf("expected at least 4 findings (unapproved repo, fingerprint, corp email, env file, aws key), got %d: %+v", len(res.Findings), res.Findings)
	}

	// Approved repo with clean commit should be CLEAN.
	cleanParsed := &gitpack.ParsedPush{
		Commits: []model.CommitRecord{
			{Hash: "3333333333333333333333333333333333333333", AuthorEmail: "alice@gmail.com", CommitterEmail: "alice@gmail.com"},
		},
		Files: []model.FileRecord{
			{Path: "README.md", FullText: "Hello open source\n"},
		},
	}
	wls := []model.WhitelistEntry{
		{EntryType: model.WhitelistApprovedRepo, Value: "github.com/myorg/oss-sdk"},
	}
	cleanRes := eng.Evaluate("github.com", "/myorg/oss-sdk.git", "https://github.com/myorg/oss-sdk.git", cleanParsed, rules, fps, wls)
	if cleanRes.RiskLevel != model.RiskClean {
		t.Fatalf("expected CLEAN risk level for approved repo, got %s (%+v)", cleanRes.RiskLevel, cleanRes.Findings)
	}
}

func TestClassifyDestinationSelfHostedGuard(t *testing.T) {
	guard := model.SelfHostedGuardSettings{
		Enabled:             true,
		Action:              model.ActionBlock,
		BlockBareIP:         true,
		BlockCustomSSHPort:  true,
		BlockCustomHTTPPort: true,
		BlockUnknownDomain:  true,
	}
	whitelists := []model.WhitelistEntry{
		{EntryType: model.WhitelistKnownSaaSHost, Value: "github.com"},
		{EntryType: model.WhitelistKnownSaaSHost, Value: "ssh.github.com"},
		{EntryType: model.WhitelistInternalHost, Value: "*.corp.internal"},
	}

	// Known SaaS over HTTPS 443 and SSH 22/443 should NOT be blocked.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "github.com:443", "443", "/org/repo.git", "https://github.com/org/repo.git", guard, whitelists); blk {
		t.Fatalf("expected github.com:443 to be allowed for audit")
	}
	if blk, _, _ := ClassifyDestination(model.ProtocolSSH, "ssh", "ssh.github.com:443", "443", "/org/repo.git", "ssh://git@ssh.github.com:443/org/repo.git", guard, whitelists); blk {
		t.Fatalf("expected ssh.github.com:443 to be allowed for audit")
	}

	// Bare IP + custom SSH port 22222 -> BLOCK
	if blk, reasons, _ := ClassifyDestination(model.ProtocolSSH, "ssh", "47.100.1.2:22222", "22222", "/dev/secret.git", "ssh://git@47.100.1.2:22222/dev/secret.git", guard, whitelists); !blk || len(reasons) < 2 {
		t.Fatalf("expected bare IP + custom SSH port 22222 to be blocked with >=2 reasons, got blk=%v reasons=%v", blk, reasons)
	}

	// Unknown personal GitLab domain over custom HTTPS port 8443 -> BLOCK
	if blk, reasons, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.my-vps.top:8443", "8443", "/dev/secret.git", "https://git.my-vps.top:8443/dev/secret.git", guard, whitelists); !blk || len(reasons) < 2 {
		t.Fatalf("expected unknown domain + custom HTTP port 8443 to be blocked, got blk=%v reasons=%v", blk, reasons)
	}

	// Internal host -> NEVER blocked
	if blk, _, _ := ClassifyDestination(model.ProtocolSSH, "ssh", "gitlab.corp.internal:2222", "2222", "/team/app.git", "ssh://git@gitlab.corp.internal:2222/team/app.git", guard, whitelists); blk {
		t.Fatalf("expected internal host to bypass self-hosted blocking")
	}
}

func TestApprovedRepoExactAndWildcardMatching(t *testing.T) {
	guard := model.SelfHostedGuardSettings{
		Enabled:             true,
		Action:              model.ActionBlock,
		BlockBareIP:         true,
		BlockCustomSSHPort:  true,
		BlockCustomHTTPPort: true,
		BlockUnknownDomain:  true,
	}
	wls := []model.WhitelistEntry{
		{EntryType: model.WhitelistApprovedRepo, Value: "https://git.example.com:8443/TeamA/core-sdk.git"},
		{EntryType: model.WhitelistApprovedRepo, Value: "git.wild.example/oss-org/*"},
		{EntryType: model.WhitelistApprovedRepo, Value: "git.case.example/Org/Repo"},
	}

	// 1. Exact match with trailing root dot and normalized default/non-default port.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.example.com.:8443", "8443", "/TeamA/core-sdk.git", "https://git.example.com:8443/TeamA/core-sdk.git", guard, wls); blk {
		t.Fatalf("expected exact repo with matching non-default port 8443 to be allowed")
	}
	// 2. Non-default port mismatch must NOT match.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.example.com:443", "443", "/TeamA/core-sdk.git", "https://git.example.com/TeamA/core-sdk.git", guard, wls); !blk {
		t.Fatalf("expected port mismatch (443 vs 8443) to be blocked")
	}
	// 3. Substring bypass attempt (query/path containing approved repo substring) must NOT match.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "evil.example", "443", "/attacker/git.example.com/TeamA/core-sdk", "https://evil.example/attacker/git.example.com/TeamA/core-sdk", guard, wls); !blk {
		t.Fatalf("expected substring bypass repo to be blocked")
	}
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.example.com:8443", "8443", "/TeamA/core-sdk-fork.git", "https://git.example.com:8443/TeamA/core-sdk-fork.git", guard, wls); !blk {
		t.Fatalf("expected prefix-similar repo core-sdk-fork to be blocked")
	}
	// 4. Case-sensitive repo path must NOT merge Org/Repo and org/repo.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.case.example:443", "443", "/Org/Repo.git", "https://git.case.example/Org/Repo.git", guard, wls); blk {
		t.Fatalf("expected exact case match Org/Repo to be allowed")
	}
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.case.example:443", "443", "/org/repo.git", "https://git.case.example/org/repo.git", guard, wls); !blk {
		t.Fatalf("expected case mismatch org/repo vs Org/Repo to be blocked")
	}
	// 5. Explicit org/* wildcard matches only path segments under oss-org/.
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.wild.example:443", "443", "/oss-org/tool.git", "https://git.wild.example/oss-org/tool.git", guard, wls); blk {
		t.Fatalf("expected org/* wildcard to match oss-org/tool")
	}
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.wild.example:443", "443", "/oss-org-evil/tool.git", "https://git.wild.example/oss-org-evil/tool.git", guard, wls); !blk {
		t.Fatalf("expected org/* wildcard NOT to match oss-org-evil/tool")
	}
	if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.wild.example:443", "443", "/oss-org", "https://git.wild.example/oss-org", guard, wls); !blk {
		t.Fatalf("expected org/* wildcard NOT to match bare /oss-org without repo segment")
	}
}

func TestApprovedRepoDefaultPortNormalizationWithoutScheme(t *testing.T) {
	guard := model.SelfHostedGuardSettings{
		Enabled:             true,
		Action:              model.ActionBlock,
		BlockBareIP:         true,
		BlockCustomSSHPort:  true,
		BlockCustomHTTPPort: true,
		BlockUnknownDomain:  true,
	}

	// All three variants must be equivalent for HTTPS requests on default port 443.
	for _, val := range []string{
		"git.example/Team/Repo",
		"git.example:443/Team/Repo",
		"https://git.example:443/Team/Repo",
	} {
		wls := []model.WhitelistEntry{{EntryType: model.WhitelistApprovedRepo, Value: val}}
		if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.example:443", "443", "/Team/Repo.git", "https://git.example/Team/Repo.git", guard, wls); blk {
			t.Fatalf("expected %q to allow HTTPS request to default port 443", val)
		}
		if blk, _, _ := ClassifyDestination(model.ProtocolHTTPS, "https", "git.example:8443", "8443", "/Team/Repo.git", "https://git.example:8443/Team/Repo.git", guard, wls); !blk {
			t.Fatalf("expected %q NOT to allow HTTPS request to non-default port 8443", val)
		}
	}

	// Schemeless :443 must NOT falsely match SSH default port 22.
	sshWL := []model.WhitelistEntry{{EntryType: model.WhitelistApprovedRepo, Value: "git.example:443/Team/Repo"}}
	if blk, _, _ := ClassifyDestination(model.ProtocolSSH, "ssh", "git.example:22", "22", "/Team/Repo.git", "ssh://git@git.example/Team/Repo.git", guard, sshWL); !blk {
		t.Fatalf("expected git.example:443/Team/Repo NOT to allow SSH on port 22")
	}
}
