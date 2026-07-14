package vault_test

import (
	"os"
	"os/exec"
	"testing"

	"keywarden/internal/sshkey"
	"keywarden/internal/vault"
)

// TestRealRBWRoundTrip exercises the vault against the REAL rbw CLI and the
// real Bitwarden vault, because the fake can only ever confirm our own
// assumptions about rbw's interface — an earlier bug hid exactly there.
//
// It writes one throwaway item and deletes it again. Opt in with:
//
//	KEYWARDEN_REAL_RBW=1 go test ./internal/vault/ -run TestRealRBW -v
func TestRealRBWRoundTrip(t *testing.T) {
	if os.Getenv("KEYWARDEN_REAL_RBW") != "1" {
		t.Skip("set KEYWARDEN_REAL_RBW=1 to run against the real rbw and vault")
	}
	const url = "git@github.com:keywarden-selftest/scratch.git"
	name := vault.ItemName(url)
	t.Cleanup(func() {
		if err := exec.Command("rbw", "remove", name).Run(); err != nil {
			t.Logf("could not remove throwaway item %q, delete it by hand: %v", name, err)
		}
	})

	c := vault.New()
	if err := c.EnsureUnlocked(); err != nil {
		t.Fatalf("EnsureUnlocked: %v", err)
	}
	kp, err := sshkey.Generate("keywarden-deploy")
	if err != nil {
		t.Fatal(err)
	}
	n := &vault.Note{
		RepoID:        "9999888877776666555544443333222f",
		RepoURL:       url,
		AgeIdentity:   "AGE-SECRET-KEY-1SELFTESTONLYNOTREAL",
		SSHPrivateKey: kp.PrivatePEM,
	}
	if err := c.Create(n); err != nil {
		t.Fatalf("Create against real rbw: %v", err)
	}

	// Read back through a spelling of the URL we did not write.
	got, err := c.FindByRepoURL("https://github.com/KeyWarden-SelfTest/Scratch")
	if err != nil {
		t.Fatalf("FindByRepoURL against real rbw: %v", err)
	}
	if got.RepoID != n.RepoID || got.AgeIdentity != n.AgeIdentity || got.SSHPrivateKey != n.SSHPrivateKey {
		t.Fatalf("real vault returned different material than we stored: id=%q age=%q sshlen=%d",
			got.RepoID, got.AgeIdentity, len(got.SSHPrivateKey))
	}

	byID, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		t.Fatalf("FindByRepoID against real rbw: %v", err)
	}
	if byID.RepoURL != "github.com/keywarden-selftest/scratch" {
		t.Fatalf("repo url from item name: got %q", byID.RepoURL)
	}

	pub, err := sshkey.PublicOf(got.SSHPrivateKey, "keywarden-deploy")
	if err != nil {
		t.Fatalf("deploy key came back from the real vault unusable: %v", err)
	}
	if pub != kp.Public {
		t.Fatal("public key derived from the round-tripped private key does not match the generated one")
	}
}
