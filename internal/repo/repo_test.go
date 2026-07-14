package repo_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"keywarden/internal/repo"
)

func TestNewIDIs128BitHex(t *testing.T) {
	id1, err := repo.NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id1) {
		t.Fatalf("want 32 hex chars, got %q", id1)
	}
	id2, _ := repo.NewID()
	if id1 == id2 {
		t.Fatal("two IDs must differ")
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	m := &repo.Metadata{ID: "abc123", Recipient: "age1xyz", Version: 1}
	if err := repo.Write(dir, m); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := repo.Read(dir)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.ID != m.ID || got.Recipient != m.Recipient || got.Version != 1 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestReadMissingIsNotAKeywardenRepo(t *testing.T) {
	_, err := repo.Read(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not a keywarden repository") {
		t.Fatalf("want 'not a keywarden repository' error, got %v", err)
	}
}

func TestResolveDest(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, "existing"), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, dest, want string
		wantErr          bool
	}{
		{"trailing slash appends source name", "keys/github/", "keys/github/id_ed25519.age", false},
		{"existing dir appends source name", "existing", "existing/id_ed25519.age", false},
		{"explicit filename gets .age suffix", "keys/gh/mykey", "keys/gh/mykey.age", false},
		{"explicit .age filename kept as-is", "keys/gh/mykey.age", "keys/gh/mykey.age", false},
		{"absolute path rejected", "/etc/evil", "", true},
		{"parent escape rejected", "../evil", "", true},
		{"sneaky escape rejected", "keys/../../evil", "", true},
		{"metadata dir rejected", ".keywarden/x", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := repo.ResolveDest(repoDir, "/home/user/.ssh/id_ed25519", c.dest)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error for %q, got %q", c.dest, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveDest(%q): %v", c.dest, err)
			}
			if got != c.want {
				t.Fatalf("ResolveDest(%q) = %q, want %q", c.dest, got, c.want)
			}
		})
	}
}

func TestSafeJoin(t *testing.T) {
	base := t.TempDir()
	if _, err := repo.SafeJoin(base, "keys/a.age"); err != nil {
		t.Fatalf("valid rel path rejected: %v", err)
	}
	if _, err := repo.SafeJoin(base, "../escape"); err == nil {
		t.Fatal("parent escape must be rejected")
	}
	if _, err := repo.SafeJoin(base, "/abs"); err == nil {
		t.Fatal("absolute path must be rejected")
	}
}
