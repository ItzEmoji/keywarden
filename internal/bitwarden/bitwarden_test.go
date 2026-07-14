package bitwarden_test

import (
	"errors"
	"os"
	"testing"

	"keywarden/internal/bitwarden"
	"keywarden/internal/testutil"
)

func setupFakeBW(t *testing.T) {
	t.Helper()
	dir := testutil.BuildFakeBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_BW_DIR", t.TempDir())
	t.Setenv("FAKE_BW_STATUS", "unlocked")
	t.Setenv("BW_SESSION", "")
}

func TestStatus(t *testing.T) {
	setupFakeBW(t)
	t.Setenv("FAKE_BW_STATUS", "locked")
	s, err := bitwarden.NewClient().Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if s != "locked" {
		t.Fatalf("want locked, got %q", s)
	}
}

func TestEnsureUnlockedWhenUnlocked(t *testing.T) {
	setupFakeBW(t)
	if err := bitwarden.NewClient().EnsureUnlocked(); err != nil {
		t.Fatalf("EnsureUnlocked: %v", err)
	}
}

func TestEnsureUnlockedWhenLockedRunsUnlock(t *testing.T) {
	setupFakeBW(t)
	t.Setenv("FAKE_BW_STATUS", "locked")
	if err := bitwarden.NewClient().EnsureUnlocked(); err != nil {
		t.Fatalf("EnsureUnlocked: %v", err)
	}
}

func TestCreateAndFindNote(t *testing.T) {
	setupFakeBW(t)
	c := bitwarden.NewClient()
	n := &bitwarden.Note{
		RepoID:        "deadbeefdeadbeefdeadbeefdeadbeef",
		RepoURL:       "git@example.com:me/secrets.git",
		AgeIdentity:   "AGE-SECRET-KEY-1TEST",
		SSHPrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
		SSHPublicKey:  "ssh-ed25519 AAAAtest keywarden-deploy",
	}
	if err := c.CreateNote(n); err != nil {
		t.Fatalf("CreateNote: %v", err)
	}

	byID, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		t.Fatalf("FindByRepoID: %v", err)
	}
	if byID.AgeIdentity != n.AgeIdentity || byID.RepoURL != n.RepoURL {
		t.Fatalf("FindByRepoID mismatch: %+v", byID)
	}

	byURL, err := c.FindByRepoURL(n.RepoURL)
	if err != nil {
		t.Fatalf("FindByRepoURL: %v", err)
	}
	if byURL.RepoID != n.RepoID {
		t.Fatalf("FindByRepoURL mismatch: %+v", byURL)
	}
}

func TestFindMissingNoteIsErrNoteNotFound(t *testing.T) {
	setupFakeBW(t)
	c := bitwarden.NewClient()
	if _, err := c.FindByRepoID("nope"); !errors.Is(err, bitwarden.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
	if _, err := c.FindByRepoURL("nope"); !errors.Is(err, bitwarden.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
}
