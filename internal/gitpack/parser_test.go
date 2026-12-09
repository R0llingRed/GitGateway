package gitpack

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseReceivePackRealGitDeltaPack(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Alice Zhang",
			"GIT_AUTHOR_EMAIL=alice@corp.com",
			"GIT_COMMITTER_NAME=Alice Zhang",
			"GIT_COMMITTER_EMAIL=alice@corp.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Repeat large line block so Git generates OFS_DELTA on the second commit.
	baseContent := strings.Repeat("package core\nfunc ProcessOrder() { /* corp internal logic */ }\n", 20)
	if err := os.WriteFile(filepath.Join(dir, "src", "service.go"), []byte(baseContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial internal commit")

	updatedContent := baseContent + "\nconst awsKey = \"AKIAIOSFODNN7EXAMPLE\"\n"
	if err := os.WriteFile(filepath.Join(dir, "src", "service.go"), []byte(updatedContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "add cloud config")
	headSHA := runGit("rev-parse", "HEAD")

	// Generate real PACK stream using git pack-objects --all --stdout.
	cmd := exec.Command("git", "pack-objects", "--all", "--stdout")
	cmd.Dir = dir
	packBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("git pack-objects failed: %v", err)
	}

	// Build receive-pack pkt-line header + PACK payload.
	line := fmt.Sprintf("0000000000000000000000000000000000000000 %s refs/heads/main\x00report-status side-band-64k push-options agent=git/2.54.0", headSHA)
	pkt := fmt.Sprintf("%04x%s0000", len(line)+4, line)

	var stream bytes.Buffer
	stream.WriteString(pkt)
	stream.Write(packBytes)

	parsed, err := ParseReceivePack(&stream)
	if err != nil {
		t.Fatalf("ParseReceivePack failed: %v", err)
	}

	if len(parsed.RefUpdates) != 1 || parsed.RefUpdates[0].RefName != "refs/heads/main" || parsed.RefUpdates[0].NewOID != headSHA {
		t.Fatalf("unexpected ref updates: %+v", parsed.RefUpdates)
	}
	if len(parsed.Commits) != 2 {
		t.Fatalf("expected 2 commits, got %d", len(parsed.Commits))
	}

	foundEmail := false
	for _, c := range parsed.Commits {
		if c.AuthorEmail == "alice@corp.com" {
			foundEmail = true
		}
	}
	if !foundEmail {
		t.Fatalf("expected author email alice@corp.com in commits: %+v", parsed.Commits)
	}

	foundSecretFile := false
	for _, f := range parsed.Files {
		if f.Path == "src/service.go" && strings.Contains(f.FullText, "AKIAIOSFODNN7EXAMPLE") {
			foundSecretFile = true
		}
	}
	if !foundSecretFile {
		t.Fatalf("expected src/service.go with delta-resolved secret content, got files: %+v", parsed.Files)
	}
}

func TestParseReceivePackLargeBlobDoesNotMisalign(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Alice",
			"GIT_AUTHOR_EMAIL=alice@corp.com",
			"GIT_COMMITTER_NAME=Alice",
			"GIT_COMMITTER_EMAIL=alice@corp.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	// Write a 17MB blob (> 16MB maxSingleObjectBytes) alongside a small secret file.
	bigData := make([]byte, 17*1024*1024)
	for i := range bigData {
		bigData[i] = byte('A' + (i % 26))
	}
	if err := os.WriteFile(filepath.Join(dir, "aaa_big.bin"), bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zzz_secret.txt"), []byte("AWS=AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "large blob plus small secret")
	headSHA := runGit("rev-parse", "HEAD")

	packBytes, err := exec.Command("git", "-C", dir, "pack-objects", "--all", "--stdout").Output()
	if err != nil {
		t.Fatalf("git pack-objects failed: %v", err)
	}

	line := fmt.Sprintf("0000000000000000000000000000000000000000 %s refs/heads/main\x00report-status", headSHA)
	pkt := fmt.Sprintf("%04x%s0000", len(line)+4, line)

	var stream bytes.Buffer
	stream.WriteString(pkt)
	stream.Write(packBytes)

	parsed, err := ParseReceivePack(&stream)
	if err != nil {
		t.Fatalf("ParseReceivePack failed on >16MB blob pack: %v", err)
	}
	if len(parsed.Commits) != 1 {
		t.Fatalf("expected 1 commit, got %d", len(parsed.Commits))
	}
	foundSmall := false
	for _, f := range parsed.Files {
		if f.Path == "zzz_secret.txt" && strings.Contains(f.FullText, "AKIAIOSFODNN7EXAMPLE") {
			foundSmall = true
		}
	}
	if !foundSmall {
		t.Fatalf("expected zzz_secret.txt to remain aligned and parsed after >16MB blob; got files: %+v", parsed.Files)
	}
}

func TestParseReceivePackVarintOverflowNoPanic(t *testing.T) {
	// pkt-line flush + PACK header (1 object) + 12 continuation bytes (0x80)
	var buf bytes.Buffer
	buf.WriteString("0000PACK\x00\x00\x00\x02\x00\x00\x00\x01")
	for i := 0; i < 12; i++ {
		buf.WriteByte(0x90)
	}
	_, err := ParseReceivePack(&buf)
	if err == nil {
		t.Fatalf("expected varint overflow error, got nil")
	}
}
