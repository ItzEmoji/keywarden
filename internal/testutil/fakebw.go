package testutil

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// BuildFakeBW compiles the fake Bitwarden CLI into a temp dir as "bw" and
// returns that dir. Callers prepend it to PATH and set FAKE_BW_DIR.
func BuildFakeBW(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate testutil source file")
	}
	src := filepath.Join(filepath.Dir(self), "..", "bitwarden", "testdata", "fakebw")
	dir := t.TempDir()
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "bw"), ".")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake bw: %v\n%s", err, out)
	}
	return dir
}
