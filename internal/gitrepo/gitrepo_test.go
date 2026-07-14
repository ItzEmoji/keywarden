package gitrepo_test

import (
	"os"
	"path/filepath"
	"testing"

	"keywarden/internal/gitrepo"
	"keywarden/internal/testutil"
)

func TestInitCommitPushCloneRoundTrip(t *testing.T) {
	remote := testutil.BareRemote(t)

	r, done, err := gitrepo.InitTemp(remote)
	if err != nil {
		t.Fatalf("InitTemp: %v", err)
	}
	defer done()

	if err := os.WriteFile(filepath.Join(r.Dir, "hello.age"), []byte("ciphertext"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitAll("keywarden: test commit"); err != nil {
		t.Fatalf("CommitAll: %v", err)
	}
	if err := r.Push(""); err != nil {
		t.Fatalf("Push: %v", err)
	}

	clone, done2, err := gitrepo.CloneTemp(remote, "")
	if err != nil {
		t.Fatalf("CloneTemp: %v", err)
	}
	defer done2()
	if _, err := os.Stat(filepath.Join(clone.Dir, "hello.age")); err != nil {
		t.Fatalf("pushed file missing in fresh clone: %v", err)
	}
}

func TestCloneTempCleanupRemovesDir(t *testing.T) {
	remote := testutil.BareRemote(t)
	r, done, err := gitrepo.InitTemp(remote)
	if err != nil {
		t.Fatal(err)
	}
	dir := r.Dir
	done()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("temp dir %s still exists after cleanup", dir)
	}
}

func TestCloneMissingRemoteFails(t *testing.T) {
	_, _, err := gitrepo.CloneTemp(filepath.Join(t.TempDir(), "does-not-exist.git"), "")
	if err == nil {
		t.Fatal("cloning a missing remote must fail")
	}
}

func TestWithDeployKeyWritesAndRemovesKeyFile(t *testing.T) {
	var keyPath string
	err := gitrepo.WithDeployKey("FAKE-PEM-CONTENT", func(env []string) error {
		for _, e := range env {
			if len(e) > 16 && e[:16] == "GIT_SSH_COMMAND=" {
				// extract path between "-i " and the next space
				cmd := e[16:]
				start := 7 // len("ssh -i ")
				end := start
				for end < len(cmd) && cmd[end] != ' ' {
					end++
				}
				keyPath = cmd[start:end]
			}
		}
		if keyPath == "" {
			t.Fatal("GIT_SSH_COMMAND not set in env")
		}
		data, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("key file not readable during fn: %v", err)
		}
		if string(data) != "FAKE-PEM-CONTENT" {
			t.Fatalf("key file content mismatch: %q", data)
		}
		info, _ := os.Stat(keyPath)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, want 0600", info.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithDeployKey: %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("key file %s still exists after WithDeployKey", keyPath)
	}
}

func TestWithDeployKeyEmptyPEMUsesDefaultEnv(t *testing.T) {
	called := false
	err := gitrepo.WithDeployKey("", func(env []string) error {
		called = true
		if env != nil {
			t.Fatal("empty pem must pass nil env (inherit)")
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("fn not called cleanly: %v", err)
	}
}
