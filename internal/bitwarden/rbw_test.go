package bitwarden_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"keywarden/internal/bitwarden"
	"keywarden/internal/testutil"
)

// setupHybrid puts BOTH fakes on PATH sharing one state dir and lets
// NewClient auto-select (rbw reads, bw writes).
func setupHybrid(t *testing.T) {
	t.Helper()
	setupFakeBW(t)
	dir := testutil.BuildFakeRBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KEYWARDEN_VAULT", "")
	t.Setenv("FAKE_RBW_LOCKED", "")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "")
}

func testNote(id, url string) *bitwarden.Note {
	return &bitwarden.Note{
		RepoID:      id,
		RepoURL:     url,
		AgeIdentity: "AGE-SECRET-KEY-1RBWTEST",
	}
}

// jsonString wraps s in JSON string quoting.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRBWCreateAndFind(t *testing.T) {
	setupHybrid(t)
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	c := bitwarden.NewClient()
	n := testNote("aaaa1111aaaa1111aaaa1111aaaa1111", "git@example.com:Me/Fast.git")
	if err := c.CreateNote(n); err != nil {
		t.Fatalf("CreateNote via rbw: %v", err)
	}
	byID, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		t.Fatalf("FindByRepoID: %v", err)
	}
	if byID.AgeIdentity != n.AgeIdentity {
		t.Fatalf("mismatch: %+v", byID)
	}
	byURL, err := c.FindByRepoURL("https://example.com/me/fast")
	if err != nil {
		t.Fatalf("FindByRepoURL with equivalent spelling: %v", err)
	}
	if byURL.RepoID != n.RepoID {
		t.Fatalf("FindByRepoURL matched wrong note: %+v", byURL)
	}
}

func TestRBWSyncRetryFindsPendingNote(t *testing.T) {
	setupHybrid(t)
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	// Simulate a note created on another machine: present on the server
	// (pending-*.json) but not yet in rbw's local database.
	body := `{"repo_id":"bbbb2222bbbb2222bbbb2222bbbb2222","repo_url":"git@example.com:me/other.git","age_identity":"AGE-SECRET-KEY-1PENDING","ssh_private_key":"","ssh_public_key":""}`
	pending := `{"name":"keywarden/bbbb2222bbbb2222bbbb2222bbbb2222","notes":` + jsonString(body) + `}`
	if err := os.WriteFile(filepath.Join(os.Getenv("FAKE_BW_DIR"), "pending-1.json"), []byte(pending), 0o600); err != nil {
		t.Fatal(err)
	}
	c := bitwarden.NewClient()
	n, err := c.FindByRepoID("bbbb2222bbbb2222bbbb2222bbbb2222")
	if err != nil {
		t.Fatalf("FindByRepoID should sync once and find the note: %v", err)
	}
	if n.AgeIdentity != "AGE-SECRET-KEY-1PENDING" {
		t.Fatalf("wrong note after sync: %+v", n)
	}
}

func TestRBWMissingNoteIsErrNoteNotFound(t *testing.T) {
	setupHybrid(t)
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	c := bitwarden.NewClient()
	if _, err := c.FindByRepoID("nope"); !errors.Is(err, bitwarden.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
	if _, err := c.FindByRepoURL("git@example.com:no/such.git"); !errors.Is(err, bitwarden.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
}

func TestRBWEnsureUnlockedWhenLockedRunsUnlock(t *testing.T) {
	setupHybrid(t)
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	t.Setenv("FAKE_RBW_LOCKED", "1")
	if err := bitwarden.NewClient().EnsureUnlocked(); err != nil {
		t.Fatalf("EnsureUnlocked should run rbw unlock and succeed: %v", err)
	}
}

func TestHybridCreateViaBWReadableViaRBW(t *testing.T) {
	setupHybrid(t)
	c := bitwarden.NewClient() // auto-select: rbw reads, bw writes
	n := testNote("cccc3333cccc3333cccc3333cccc3333", "git@example.com:me/hybrid.git")
	if err := c.CreateNote(n); err != nil {
		t.Fatalf("CreateNote (hybrid): %v", err)
	}
	// Read path must see the note (shared fake state) ...
	got, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		t.Fatalf("FindByRepoID via rbw after bw write: %v", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		t.Fatalf("mismatch: %+v", got)
	}
	// ... and the composite must have refreshed rbw's local database.
	if _, err := os.Stat(filepath.Join(os.Getenv("FAKE_BW_DIR"), "sync-ran")); err != nil {
		t.Fatal("CreateNote via bw must trigger rbw sync so the note is visible to rbw reads")
	}
}

func TestVaultRoutingOverride(t *testing.T) {
	setupHybrid(t)
	// Break rbw completely; forcing bw must still work...
	t.Setenv("FAKE_RBW_LOCKED", "1")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "1")
	t.Setenv("KEYWARDEN_VAULT", "bw")
	if err := bitwarden.NewClient().EnsureUnlocked(); err != nil {
		t.Fatalf("KEYWARDEN_VAULT=bw must bypass rbw entirely: %v", err)
	}
	// ...and forcing rbw must surface the rbw failure.
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	if err := bitwarden.NewClient().EnsureUnlocked(); err == nil {
		t.Fatal("KEYWARDEN_VAULT=rbw with a broken rbw must fail")
	}
}
