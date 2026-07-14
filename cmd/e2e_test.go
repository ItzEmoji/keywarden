package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"keywarden/internal/sshkey"
	"keywarden/internal/testutil"
)

// TestEndToEnd exercises the full advertised flow against a local bare remote
// and the fake Bitwarden CLI: init -> add -> list -> use -> status.
func TestEndToEnd(t *testing.T) {
	setupEnv(t)
	runE2EFlow(t)
}

// TestEndToEndRBW runs the same flow with the fake rbw also installed, so the
// whole flow — the init write included — goes through the rbw backend.
func TestEndToEndRBW(t *testing.T) {
	setupEnvRBW(t)
	runE2EFlow(t)
	if !noteWrittenByRBW(t) {
		t.Fatal("with rbw installed, init must store the note through rbw, not bw")
	}
}

func runE2EFlow(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := testutil.BareRemote(t)

	out := runCLI(t, "\n", "init", remote)
	if !strings.Contains(out, "Initialized keywarden repository.") {
		t.Fatalf("init output:\n%s", out)
	}

	kp, err := sshkey.Generate("e2e-key")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "id_e2e")
	if err := os.WriteFile(src, []byte(kp.PrivatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "", "add", "ssh", src, remote, "keys/github/")

	out = runCLI(t, "", "list", remote)
	if !strings.Contains(out, "keys/github/id_e2e.age") {
		t.Fatalf("list output:\n%s", out)
	}

	if _, err := exec.LookPath("ssh-agent"); err == nil {
		sock := testutil.StartAgent(t)
		t.Setenv("SSH_AUTH_SOCK", sock)
		out = runCLI(t, "", "use", "ssh", remote, "keys/github/id_e2e.age")
		if !strings.Contains(out, "Loaded") {
			t.Fatalf("use output:\n%s", out)
		}
	}

	out = runCLI(t, "", "status", remote)
	if !strings.Contains(out, "status: OK") {
		t.Fatalf("status output:\n%s", out)
	}
}
