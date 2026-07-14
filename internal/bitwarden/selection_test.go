package bitwarden_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"keywarden/internal/bitwarden"
	"keywarden/internal/testutil"
)

// setupPATH builds both fakes, then puts only the named ones on PATH ("bw",
// "rbw", or both). A CLI left out is genuinely absent from PATH, so backend
// selection is exercised for real rather than against the dev machine's PATH.
func setupPATH(t *testing.T, clis ...string) {
	t.Helper()
	dirs := map[string]string{
		"bw":  testutil.BuildFakeBW(t),
		"rbw": testutil.BuildFakeRBW(t),
	}
	path := ""
	for _, cli := range clis {
		dir, ok := dirs[cli]
		if !ok {
			t.Fatalf("unknown fake CLI %q", cli)
		}
		if path != "" {
			path += string(os.PathListSeparator)
		}
		path += dir
	}
	t.Setenv("PATH", path)
	t.Setenv("FAKE_BW_DIR", t.TempDir())
	t.Setenv("FAKE_BW_STATUS", "unlocked")
	t.Setenv("BW_SESSION", "")
	t.Setenv("KEYWARDEN_VAULT", "")
	t.Setenv("FAKE_RBW_LOCKED", "")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "")
}

// writerOf reports which fake CLI created the stored item. fakebw writes the
// bw item JSON (which carries a secure-note "type"); fakerbw writes only
// {name, notes}. That difference is the fingerprint of the write path.
func writerOf(t *testing.T, repoID string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(os.Getenv("FAKE_BW_DIR"), "item-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no item file written for %s (glob err: %v)", repoID, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var it map[string]any
		if err := json.Unmarshal(b, &it); err != nil {
			t.Fatal(err)
		}
		if name, _ := it["name"].(string); name != bitwarden.NoteName(repoID) {
			continue
		}
		if _, isSecureNote := it["type"]; isSecureNote {
			return "bw"
		}
		return "rbw"
	}
	t.Fatalf("no item named %s among %v", bitwarden.NoteName(repoID), files)
	return ""
}

// createAndRead runs a full write-then-read cycle through the selected backend.
func createAndRead(t *testing.T, repoID string) {
	t.Helper()
	c := bitwarden.NewClient()
	n := testNote(repoID, "git@example.com:me/select.git")
	if err := c.CreateNote(n); err != nil {
		t.Fatalf("CreateNote: %v", err)
	}
	got, err := c.FindByRepoID(repoID)
	if err != nil {
		t.Fatalf("FindByRepoID: %v", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		t.Fatalf("read back wrong note: %+v", got)
	}
}

func TestSelectsRBWWhenBothInstalled(t *testing.T) {
	setupPATH(t, "bw", "rbw")
	const id = "1111aaaa1111aaaa1111aaaa1111aaaa"
	createAndRead(t, id)
	if w := writerOf(t, id); w != "rbw" {
		t.Fatalf("with both CLIs installed the write must go through rbw, went through %s", w)
	}
}

func TestFallsBackToBWWhenRBWAbsent(t *testing.T) {
	setupPATH(t, "bw")
	const id = "2222bbbb2222bbbb2222bbbb2222bbbb"
	createAndRead(t, id)
	if w := writerOf(t, id); w != "bw" {
		t.Fatalf("without rbw the write must go through bw, went through %s", w)
	}
}

func TestUsesRBWWhenBWAbsent(t *testing.T) {
	setupPATH(t, "rbw")
	const id = "3333cccc3333cccc3333cccc3333cccc"
	createAndRead(t, id)
	if w := writerOf(t, id); w != "rbw" {
		t.Fatalf("without bw the write must go through rbw, went through %s", w)
	}
}

func TestVaultOverrideForcesBWWhenRBWInstalled(t *testing.T) {
	setupPATH(t, "bw", "rbw")
	t.Setenv("KEYWARDEN_VAULT", "bw")
	const id = "4444dddd4444dddd4444dddd4444dddd"
	createAndRead(t, id)
	if w := writerOf(t, id); w != "bw" {
		t.Fatalf("KEYWARDEN_VAULT=bw must force bw, write went through %s", w)
	}
}

func TestVaultOverrideForcesRBW(t *testing.T) {
	setupPATH(t, "bw", "rbw")
	t.Setenv("KEYWARDEN_VAULT", "rbw")
	const id = "5555eeee5555eeee5555eeee5555eeee"
	createAndRead(t, id)
	if w := writerOf(t, id); w != "rbw" {
		t.Fatalf("KEYWARDEN_VAULT=rbw must force rbw, write went through %s", w)
	}
}

// A note written by bw (before rbw was installed, or on another machine) must
// stay readable once rbw becomes the selected backend.
func TestRBWReadsNoteWrittenByBW(t *testing.T) {
	setupPATH(t, "bw", "rbw")
	t.Setenv("KEYWARDEN_VAULT", "bw")
	const id = "6666ffff6666ffff6666ffff6666ffff"
	n := testNote(id, "git@example.com:me/legacy.git")
	if err := bitwarden.NewClient().CreateNote(n); err != nil {
		t.Fatalf("CreateNote via bw: %v", err)
	}
	if w := writerOf(t, id); w != "bw" {
		t.Fatalf("setup: note should have been written by bw, got %s", w)
	}

	t.Setenv("KEYWARDEN_VAULT", "")
	got, err := bitwarden.NewClient().FindByRepoID(id)
	if err != nil {
		t.Fatalf("rbw must read a note written by bw: %v", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		t.Fatalf("mismatch: %+v", got)
	}
}
