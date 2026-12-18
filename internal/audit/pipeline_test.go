package audit

import (
	"path/filepath"
	"strings"
	"testing"

	"gitgateway/internal/dlp"
	"gitgateway/internal/model"
	"gitgateway/internal/store"
)

func TestRecordGitPushTruncatedMessageReflectsBlockedStatus(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	pipe := NewPipeline(st, dlp.NewEngine([]string{"corp.com"}))

	pipe.RecordGitPush(PushInput{
		Protocol:       model.ProtocolHTTPS,
		ClientIP:       "192.0.2.10",
		DeviceID:       "ss-node/10001",
		Employee:       "zhangsan",
		TargetHost:     "private.git.example",
		RepoPath:       "/dev/secret.git",
		TargetURL:      "https://private.git.example/dev/secret.git",
		UpstreamStatus: "BLOCKED",
		Blocked:        true,
		RawPayload:     []byte("truncated-bytes"),
		Truncated:      true,
	})

	pipe.RecordGitPush(PushInput{
		Protocol:       model.ProtocolHTTPS,
		ClientIP:       "192.0.2.11",
		DeviceID:       "ss-node/10002",
		Employee:       "lisi",
		TargetHost:     "github.com",
		RepoPath:       "/org/repo.git",
		TargetURL:      "https://github.com/org/repo.git",
		UpstreamStatus: "200",
		Blocked:        false,
		RawPayload:     []byte("truncated-bytes"),
		Truncated:      true,
	})

	items, total, err := st.ListAudits("", "", "", 10, 0)
	if err != nil || total != 2 {
		t.Fatalf("ListAudits: total=%d err=%v", total, err)
	}

	var sawBlocked, sawAllowed bool
	for _, item := range items {
		var truncEvidence string
		for _, f := range item.Findings {
			if f.RuleName == "大体积推送审计缓冲区截断" {
				truncEvidence = f.Evidence
			}
		}
		if truncEvidence == "" {
			t.Fatalf("missing truncation finding on item %+v", item)
		}
		if item.UpstreamStatus == "BLOCKED" {
			sawBlocked = true
			if !strings.Contains(truncEvidence, "已阻断") || strings.Contains(truncEvidence, "已放行") {
				t.Fatalf("blocked truncated push had misleading evidence: %q", truncEvidence)
			}
		} else {
			sawAllowed = true
			if !strings.Contains(truncEvidence, "已放行") {
				t.Fatalf("allowed truncated push missing pass-through evidence: %q", truncEvidence)
			}
		}
	}
	if !sawBlocked || !sawAllowed {
		t.Fatalf("expected both blocked and allowed truncated items, got blocked=%v allowed=%v", sawBlocked, sawAllowed)
	}
}
