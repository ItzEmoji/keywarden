package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keywarden/internal/testutil"
)

func TestStatusHealthyRepo(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	src := filepath.Join(t.TempDir(), "id_a")
	if err := os.WriteFile(src, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "", "add", "ssh", src, remote, "keys/")

	out := runCLI(t, "", "status", remote)
	if !strings.Contains(out, "status: OK") {
		t.Fatalf("want status: OK, got:\n%s", out)
	}
	if !strings.Contains(out, "1 secret(s) stored") {
		t.Fatalf("want secret count, got:\n%s", out)
	}
}

func TestStatusUninitializedRepoFails(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	rootCmd.SetArgs([]string{"status", remote})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("status on an uninitialized repo must exit non-zero")
	}
}
