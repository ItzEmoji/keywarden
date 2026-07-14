package sshkey_test

import (
	"crypto/ed25519"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"keywarden/internal/sshkey"
	"keywarden/internal/testutil"
)

func TestGenerateProducesParseableKeyPair(t *testing.T) {
	kp, err := sshkey.Generate("keywarden-test")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	key, err := ssh.ParseRawPrivateKey([]byte(kp.PrivatePEM))
	if err != nil {
		t.Fatalf("private key does not parse: %v", err)
	}
	if _, ok := key.(*ed25519.PrivateKey); !ok {
		t.Fatalf("want *ed25519.PrivateKey, got %T", key)
	}

	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(kp.Public))
	if err != nil {
		t.Fatalf("public key does not parse: %v", err)
	}
	if pub.Type() != "ssh-ed25519" {
		t.Fatalf("want ssh-ed25519, got %s", pub.Type())
	}
	if comment != "keywarden-test" {
		t.Fatalf("want comment keywarden-test, got %q", comment)
	}
	if strings.Contains(kp.Public, "\n") && !strings.HasSuffix(kp.Public, "\n") {
		t.Fatal("public key must be a single line")
	}
}

func TestLoadIntoAgent(t *testing.T) {
	if _, err := exec.LookPath("ssh-agent"); err != nil {
		t.Skip("ssh-agent not available")
	}
	sock := testutil.StartAgent(t)
	t.Setenv("SSH_AUTH_SOCK", sock)

	kp, err := sshkey.Generate("kw")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := sshkey.LoadIntoAgent([]byte(kp.PrivatePEM), "kw-agent-test", time.Hour); err != nil {
		t.Fatalf("LoadIntoAgent: %v", err)
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	defer conn.Close()
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		t.Fatalf("agent list: %v", err)
	}
	for _, k := range keys {
		if k.Comment == "kw-agent-test" {
			return
		}
	}
	t.Fatalf("key with comment kw-agent-test not found in agent (%d keys)", len(keys))
}

func TestLoadIntoAgentNoSocketFails(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	kp, _ := sshkey.Generate("kw")
	err := sshkey.LoadIntoAgent([]byte(kp.PrivatePEM), "x", 0)
	if err == nil || !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
		t.Fatalf("want SSH_AUTH_SOCK error, got %v", err)
	}
}

func TestPublicOfDerivesGeneratedPublicKey(t *testing.T) {
	kp, err := sshkey.Generate("keywarden-deploy")
	if err != nil {
		t.Fatal(err)
	}
	got, err := sshkey.PublicOf(kp.PrivatePEM, "keywarden-deploy")
	if err != nil {
		t.Fatalf("PublicOf: %v", err)
	}
	if got != kp.Public {
		t.Fatalf("derived public key does not match the generated one:\n got: %s\nwant: %s", got, kp.Public)
	}
}

func TestPublicOfRejectsGarbage(t *testing.T) {
	if _, err := sshkey.PublicOf("not a key", "c"); err == nil {
		t.Fatal("PublicOf must reject data that is not an SSH private key")
	}
}
