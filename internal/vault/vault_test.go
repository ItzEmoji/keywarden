package vault_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keywarden/internal/sshkey"
	"keywarden/internal/testutil"
	"keywarden/internal/vault"
)

// setup puts the fake rbw on PATH with a fresh, empty vault.
func setup(t *testing.T) {
	t.Helper()
	dir := testutil.BuildFakeRBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_RBW_DIR", t.TempDir())
	t.Setenv("FAKE_RBW_LOCKED", "")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "")
}

func testNote(id, url string) *vault.Note {
	return &vault.Note{
		RepoID:        id,
		RepoURL:       url,
		AgeIdentity:   "AGE-SECRET-KEY-1TEST",
		SSHPrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
	}
}

// storedItem reads the fake's on-disk record for the given item name.
func storedItem(t *testing.T, name string) map[string]string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(os.Getenv("FAKE_RBW_DIR"), "item-*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var it map[string]string
		if err := json.Unmarshal(b, &it); err != nil {
			t.Fatal(err)
		}
		if it["name"] == name {
			return it
		}
	}
	t.Fatalf("no stored item named %q (files: %v)", name, files)
	return nil
}

// The item name is what makes lookup O(1), so pin its exact shape.
func TestItemNameIsKeywardenDashNormalizedURL(t *testing.T) {
	const want = "keywarden - github.com/itzemoji/keys-new-test"
	for _, url := range []string{
		"git@github.com:ItzEmoji/keys-new-test.git",
		"https://github.com/ItzEmoji/keys-new-test",
		"ssh://git@github.com/itzemoji/keys-new-test.git",
	} {
		if got := vault.ItemName(url); got != want {
			t.Fatalf("ItemName(%q) = %q, want %q", url, got, want)
		}
	}
}

// Material must land in rbw's real fields, not in a JSON blob.
func TestCreateStoresMaterialInRealFields(t *testing.T) {
	setup(t)
	n := testNote("5034a328cc08aa6113255bc380cc8c9d", "git@github.com:ItzEmoji/keys-new-test.git")
	if err := vault.New().Create(n); err != nil {
		t.Fatalf("Create: %v", err)
	}
	it := storedItem(t, "keywarden - github.com/itzemoji/keys-new-test")
	if it["username"] != n.RepoID {
		t.Errorf("repo id must be the username: got %q, want %q", it["username"], n.RepoID)
	}
	if it["password"] != n.AgeIdentity {
		t.Errorf("age key must be the password: got %q, want %q", it["password"], n.AgeIdentity)
	}
	// rbw strips trailing whitespace from the note, so the stored bytes are the
	// key minus its final newline; reads put it back (see TestKeyRoundTripsExactly).
	if want := strings.TrimRight(n.SSHPrivateKey, "\n"); it["notes"] != want {
		t.Errorf("ssh key must be the notes: got %q, want %q", it["notes"], want)
	}
}

// The deploy key must survive the vault byte-for-byte: rbw trims the trailing
// newline off the note, and an OpenSSH PEM without it will not parse.
func TestKeyRoundTripsExactly(t *testing.T) {
	setup(t)
	c := vault.New()
	kp, err := sshkey.Generate("keywarden-deploy")
	if err != nil {
		t.Fatal(err)
	}
	n := testNote("7777aaaa7777aaaa7777aaaa7777aaaa", "git@github.com:me/roundtrip.git")
	n.SSHPrivateKey = kp.PrivatePEM
	if err := c.Create(n); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := c.FindByRepoURL(n.RepoURL)
	if err != nil {
		t.Fatal(err)
	}
	if got.SSHPrivateKey != kp.PrivatePEM {
		t.Fatalf("key did not round-trip byte-for-byte:\n got %q\nwant %q", got.SSHPrivateKey, kp.PrivatePEM)
	}
	pub, err := sshkey.PublicOf(got.SSHPrivateKey, "keywarden-deploy")
	if err != nil {
		t.Fatalf("key from the vault does not parse: %v", err)
	}
	if pub != kp.Public {
		t.Fatal("public key derived from the round-tripped key does not match")
	}
}

func TestFindByRepoURLAcrossEquivalentSpellings(t *testing.T) {
	setup(t)
	c := vault.New()
	n := testNote("5034a328cc08aa6113255bc380cc8c9d", "git@github.com:ItzEmoji/keys-new-test.git")
	if err := c.Create(n); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, spelling := range []string{
		"git@github.com:itzemoji/keys-new-test",
		"https://github.com/ItzEmoji/keys-new-test.git",
		"ssh://git@github.com/itzemoji/Keys-New-Test",
	} {
		got, err := c.FindByRepoURL(spelling)
		if err != nil {
			t.Fatalf("FindByRepoURL(%q): %v", spelling, err)
		}
		if got.RepoID != n.RepoID || got.AgeIdentity != n.AgeIdentity || got.SSHPrivateKey != n.SSHPrivateKey {
			t.Fatalf("FindByRepoURL(%q) returned wrong material: %+v", spelling, got)
		}
	}
}

func TestFindByRepoIDMatchesUsernameColumn(t *testing.T) {
	setup(t)
	c := vault.New()
	other := testNote("aaaa1111aaaa1111aaaa1111aaaa1111", "git@github.com:me/other.git")
	if err := c.Create(other); err != nil {
		t.Fatal(err)
	}
	n := testNote("5034a328cc08aa6113255bc380cc8c9d", "git@github.com:ItzEmoji/keys-new-test.git")
	if err := c.Create(n); err != nil {
		t.Fatal(err)
	}
	got, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		t.Fatalf("FindByRepoID: %v", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		t.Fatalf("FindByRepoID matched the wrong item: %+v", got)
	}
	if got.RepoURL != "github.com/itzemoji/keys-new-test" {
		t.Fatalf("RepoURL should come back from the item name, got %q", got.RepoURL)
	}
}

// A note created on another machine is not in the local db until a sync.
func TestSyncRetryFindsPendingNote(t *testing.T) {
	setup(t)
	body := `{"name":"keywarden - github.com/me/pending","username":"bbbb2222bbbb2222bbbb2222bbbb2222","password":"AGE-SECRET-KEY-1PENDING","notes":"-----BEGIN OPENSSH PRIVATE KEY-----\npending\n"}`
	if err := os.WriteFile(filepath.Join(os.Getenv("FAKE_RBW_DIR"), "pending-1.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := vault.New().FindByRepoURL("git@github.com:me/pending.git")
	if err != nil {
		t.Fatalf("FindByRepoURL must sync once and find the note: %v", err)
	}
	if got.AgeIdentity != "AGE-SECRET-KEY-1PENDING" {
		t.Fatalf("wrong note after sync: %+v", got)
	}
}

func TestMissingNoteIsErrNoteNotFound(t *testing.T) {
	setup(t)
	c := vault.New()
	if _, err := c.FindByRepoURL("git@github.com:no/such.git"); !errors.Is(err, vault.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
	if _, err := c.FindByRepoID("nope"); !errors.Is(err, vault.ErrNoteNotFound) {
		t.Fatalf("want ErrNoteNotFound, got %v", err)
	}
}

func TestEnsureUnlockedWhenLockedRunsUnlock(t *testing.T) {
	setup(t)
	t.Setenv("FAKE_RBW_LOCKED", "1")
	if err := vault.New().EnsureUnlocked(); err != nil {
		t.Fatalf("EnsureUnlocked should run rbw unlock and succeed: %v", err)
	}
}

func TestEnsureUnlockedSurfacesUnlockFailure(t *testing.T) {
	setup(t)
	t.Setenv("FAKE_RBW_LOCKED", "1")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "1")
	if err := vault.New().EnsureUnlocked(); err == nil {
		t.Fatal("a failing rbw unlock must be surfaced, not swallowed")
	}
}

func TestCheckInstalledRequiresRBW(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no rbw anywhere
	err := vault.CheckInstalled()
	if err == nil {
		t.Fatal("CheckInstalled must fail when rbw is absent")
	}
	if msg := err.Error(); !strings.Contains(msg, "rbw") {
		t.Fatalf("install message must name rbw, got: %s", msg)
	}
}
