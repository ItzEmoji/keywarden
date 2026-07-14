package testutil

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// BuildFakeRBW compiles the fake rbw CLI into a temp dir as "rbw" and returns
// that dir. Callers prepend it to PATH; it shares FAKE_BW_DIR with fakebw.
func BuildFakeRBW(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate testutil source file")
	}
	src := filepath.Join(filepath.Dir(self), "..", "bitwarden", "testdata", "fakerbw")
	dir := t.TempDir()
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "rbw"), ".")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake rbw: %v\n%s", err, out)
	}
	return dir
}
