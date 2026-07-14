package testutil

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// BareRemote creates a local bare git repository to stand in for the remote.
func BareRemote(t *testing.T) string {
	t.Helper()
	remote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", "-b", "main", remote).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, out)
	}
	return remote
}
