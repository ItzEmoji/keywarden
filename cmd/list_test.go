package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keywarden/internal/testutil"
)

func TestListShowsEncryptedFiles(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	src := filepath.Join(t.TempDir(), "id_a")
	if err := os.WriteFile(src, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "", "add", "ssh", src, remote, "keys/github/")
	runCLI(t, "", "add", "ssh", src, remote, "servers/prod/deploy")

	out := runCLI(t, "", "list", remote)
	if !strings.Contains(out, "keys/github/id_a.age") {
		t.Fatalf("missing first secret in list output:\n%s", out)
	}
	if !strings.Contains(out, "servers/prod/deploy.age") {
		t.Fatalf("missing second secret in list output:\n%s", out)
	}
	if !strings.Contains(out, "2 secret(s)") {
		t.Fatalf("missing count in list output:\n%s", out)
	}
}

// TestListWorksWithDeployKeyOnly proves list does not depend on the caller's
// personal git access: the URL recorded in the Bitwarden note is the only way
// to reach the repo, exactly like a machine whose sole access is the deploy key.
func TestListWorksWithDeployKeyOnly(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	src := filepath.Join(t.TempDir(), "id_a")
	if err := os.WriteFile(src, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "", "add", "ssh", src, remote, "keys/")

	out := runCLI(t, "", "list", remote)
	if !strings.Contains(out, "keys/id_a.age") {
		t.Fatalf("list must use the note's deploy key, got:\n%s", out)
	}
}

func TestListEmptyRepo(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)
	out := runCLI(t, "", "list", remote)
	if !strings.Contains(out, "no secrets stored yet") {
		t.Fatalf("want empty message, got:\n%s", out)
	}
}
