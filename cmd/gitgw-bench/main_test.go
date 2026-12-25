package main

import (
	"bytes"
	"strings"
	"testing"

	"gitgateway/internal/gitpack"
)

func TestBuildGitPushPayloadSmall(t *testing.T) {
	payload, err := buildGitPushPayload(64*1024, "unit-small")
	if err != nil {
		t.Fatalf("buildGitPushPayload: %v", err)
	}
	parsed, err := gitpack.ParseReceivePack(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ParseReceivePack: %v", err)
	}
	if len(parsed.RefUpdates) != 1 || parsed.RefUpdates[0].RefName != "refs/heads/bench" {
		t.Fatalf("unexpected ref updates: %+v", parsed.RefUpdates)
	}
	if len(parsed.Commits) != 1 {
		t.Fatalf("expected 1 commit, got %d", len(parsed.Commits))
	}
	if parsed.Commits[0].AuthorEmail != "bench@corp.com" {
		t.Fatalf("unexpected author email: %s", parsed.Commits[0].AuthorEmail)
	}

	foundMain := false
	foundAsset := false
	for _, f := range parsed.Files {
		if f.Path == "main.go" && strings.Contains(f.FullText, "AKIAIOSFODNN7EXAMPLE") {
			foundMain = true
		}
		if strings.HasPrefix(f.Path, "asset_") {
			foundAsset = true
		}
	}
	if !foundMain || !foundAsset {
		t.Fatalf("expected main.go (with sample key) and asset_*.bin, got files=%+v", parsed.Files)
	}
}

func TestBuildGitPushPayloadMultiBlob(t *testing.T) {
	// 5 MiB spans 3 chunks (2 + 2 + 1 MiB) so each blob stays < 16 MiB gitpack single-object limit.
	target := 5 * 1024 * 1024
	payload, err := buildGitPushPayload(target, "unit-multi")
	if err != nil {
		t.Fatalf("buildGitPushPayload: %v", err)
	}
	if len(payload) < target {
		t.Fatalf("expected incompressible payload >= %d bytes, got %d", target, len(payload))
	}
	parsed, err := gitpack.ParseReceivePack(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ParseReceivePack: %v", err)
	}
	if len(parsed.Commits) != 1 {
		t.Fatalf("expected 1 commit, got %d", len(parsed.Commits))
	}
	var assets int
	for _, f := range parsed.Files {
		if strings.HasPrefix(f.Path, "asset_") {
			assets++
		}
	}
	if assets < 3 {
		t.Fatalf("expected >= 3 asset blobs, got %d", assets)
	}
}
