package cmd

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"keywarden/internal/sshkey"
	"keywarden/internal/testutil"
)

func TestUseSSHLoadsKeyIntoAgent(t *testing.T) {
	if _, err := exec.LookPath("ssh-agent"); err != nil {
		t.Skip("ssh-agent not available")
	}
	setupEnv(t)
	remote := testutil.BareRemote(t)
	runCLI(t, "\n", "init", remote)

	// The stored secret must be a real SSH key for the agent to accept it.
	kp, err := sshkey.Generate("stored-key")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "id_stored")
	if err := os.WriteFile(src, []byte(kp.PrivatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "", "add", "ssh", src, remote, "keys/")

	sock := testutil.StartAgent(t)
	t.Setenv("SSH_AUTH_SOCK", sock)

	out := runCLI(t, "", "use", "ssh", remote, "keys/id_stored.age")
	if !strings.Contains(out, "Loaded") {
		t.Fatalf("use must confirm the load, got:\n%s", out)
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range keys {
		if strings.HasPrefix(k.Comment, "keywarden:") && strings.Contains(k.Comment, "keys/id_stored.age") {
			found = true
		}
	}
	if !found {
		t.Fatalf("agent does not hold the keywarden key (%d keys)", len(keys))
	}
}

func TestUseSSHFailsWithoutAgent(t *testing.T) {
	setupEnv(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	rootCmd.SetArgs([]string{"use", "ssh", "some-url", "keys/x.age"})
	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
		t.Fatalf("use without agent must fail mentioning SSH_AUTH_SOCK, got %v", err)
	}
}
