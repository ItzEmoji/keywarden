package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keywarden/internal/bitwarden"
	"keywarden/internal/crypto"
	"keywarden/internal/gitrepo"
	"keywarden/internal/repo"
	"keywarden/internal/testutil"
)

func TestAddSSHEncryptsCommitsAndPushes(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	src := filepath.Join(t.TempDir(), "id_test")
	plaintext := "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-material\n-----END OPENSSH PRIVATE KEY-----\n"
	if err := os.WriteFile(src, []byte(plaintext), 0o600); err != nil {
		t.Fatal(err)
	}

	out := runCLI(t, "", "add", "ssh", src, remote, "keys/github/")
	if !strings.Contains(out, "keys/github/id_test.age") {
		t.Fatalf("add must report the stored path, got:\n%s", out)
	}
	if !strings.Contains(out, "plaintext original still exists") {
		t.Fatalf("add must remind about the plaintext original, got:\n%s", out)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("add must not delete the source file: %v", err)
	}

	// Fresh clone: encrypted file is there, decrypts to the original,
	// and no plaintext leaked anywhere in the repo.
	clone, done, err := gitrepo.CloneTemp(remote, "")
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	ct, err := os.ReadFile(filepath.Join(clone.Dir, "keys", "github", "id_test.age"))
	if err != nil {
		t.Fatalf("encrypted file missing on remote: %v", err)
	}
	if strings.Contains(string(ct), "secret-material") {
		t.Fatal("stored file contains plaintext")
	}

	meta, err := repo.Read(clone.Dir)
	if err != nil {
		t.Fatal(err)
	}
	note, err := bitwarden.NewClient().FindByRepoID(meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.Decrypt(ct, note.AgeIdentity)
	if err != nil {
		t.Fatalf("decrypt round trip: %v", err)
	}
	if string(pt) != plaintext {
		t.Fatalf("decrypted content mismatch")
	}
}

func TestAddRejectsEscapingDest(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	src := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	rootCmd.SetArgs([]string{"add", "ssh", src, remote, "../evil"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("add with escaping destination must fail")
	}
}
