package cmd

import (
	"strings"
	"testing"

	"keywarden/internal/bitwarden"
	"keywarden/internal/gitrepo"
	"keywarden/internal/repo"
	"keywarden/internal/testutil"
)

func TestInitBootstrapsRepoAndNote(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)

	out := runCLI(t, "\n", "init", remote)
	if !strings.Contains(out, "ssh-ed25519") {
		t.Fatalf("init must print the deploy public key, got:\n%s", out)
	}

	// The remote now contains keywarden metadata.
	clone, done, err := gitrepo.CloneTemp(remote, "")
	if err != nil {
		t.Fatalf("clone after init: %v", err)
	}
	defer done()
	meta, err := repo.Read(clone.Dir)
	if err != nil {
		t.Fatalf("metadata missing after init: %v", err)
	}
	if !strings.HasPrefix(meta.Recipient, "age1") {
		t.Fatalf("bad recipient in metadata: %q", meta.Recipient)
	}

	// The Bitwarden note exists and matches.
	note, err := bitwarden.NewClient().FindByRepoID(meta.ID)
	if err != nil {
		t.Fatalf("bitwarden note missing after init: %v", err)
	}
	if note.RepoURL != remote {
		t.Fatalf("note repo_url = %q, want %q", note.RepoURL, remote)
	}
	if !strings.HasPrefix(note.AgeIdentity, "AGE-SECRET-KEY-1") {
		t.Fatalf("note has invalid age identity")
	}
}

func TestInitRejectsSchemelessURLBeforeDoingAnything(t *testing.T) {
	setupEnv(t)
	rootCmd.SetArgs([]string{"init", "github.com/itzemoji/key-test"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("init with a scheme-less URL must fail")
	}
	if !strings.Contains(err.Error(), "git@github.com:itzemoji/key-test.git") {
		t.Fatalf("error must suggest the SSH form, got: %v", err)
	}
}

func TestInitIsIdempotent(t *testing.T) {
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)
	out := runCLI(t, "", "init", remote)
	if !strings.Contains(out, "Already initialized") {
		t.Fatalf("second init must report already initialized, got:\n%s", out)
	}
}
