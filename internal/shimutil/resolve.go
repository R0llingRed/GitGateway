package shimutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ResolveRealBinary locates the real OS binary (e.g. git or ssh) while strictly skipping
// the current shim executable (via os.SameFile) to prevent infinite recursion when shims
// are placed ahead of system binaries in PATH.
func ResolveRealBinary(envKey, baseName string) (string, error) {
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			if info, err := os.Stat(v); err == nil && !info.IsDir() {
				return v, nil
			}
		}
	}

	selfPath, _ := os.Executable()
	var selfInfo os.FileInfo
	if selfPath != "" {
		selfInfo, _ = os.Stat(selfPath)
	}

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}

	if selfPath != "" {
		sideReal := filepath.Join(filepath.Dir(selfPath), baseName+".real"+exeSuffix)
		if info, err := os.Stat(sideReal); err == nil && !info.IsDir() {
			if selfInfo == nil || !os.SameFile(selfInfo, info) {
				return sideReal, nil
			}
		}
	}

	pathEnv := os.Getenv("PATH")
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, baseName+exeSuffix)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			continue
		}
		if selfInfo != nil && os.SameFile(selfInfo, info) {
			continue
		}
		return cand, nil
	}

	// Standard fallback locations
	fallbacks := []string{
		"/usr/bin/" + baseName,
		"/usr/local/bin/" + baseName,
		"/opt/homebrew/bin/" + baseName,
	}
	for _, fb := range fallbacks {
		if info, err := os.Stat(fb); err == nil && !info.IsDir() {
			if selfInfo == nil || !os.SameFile(selfInfo, info) {
				return fb, nil
			}
		}
	}
	return "", fmt.Errorf("unable to locate real %s binary", baseName)
}
