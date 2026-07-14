// Package bitwarden stores keywarden's per-repository key material in a
// Bitwarden vault. It talks to one CLI per process: the rbw agent when it is
// installed (it answers in milliseconds over a user-only Unix socket), and the
// official bw CLI otherwise. Session material lives in process memory or the
// rbw agent — never on disk, never printed.
package bitwarden

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

const installInstructions = `no Bitwarden CLI found (looked for "rbw" and "bw").

Install at least one of:
  nix profile install nixpkgs#rbw            (fast Rust client, recommended)
  nix profile install nixpkgs#bitwarden-cli  (official client)
  npm install -g @bitwarden/cli
then log in (rbw register && rbw login, or bw login) and re-run keywarden.`

// ErrNoteNotFound is returned when no keywarden note matches; check with errors.Is.
var ErrNoteNotFound = errors.New("no keywarden note found in Bitwarden")

// Note is the private material keywarden stores per repository, serialized as
// JSON into the body of a Bitwarden item named keywarden/<repo_id>.
type Note struct {
	RepoID        string `json:"repo_id"`
	RepoURL       string `json:"repo_url"`
	AgeIdentity   string `json:"age_identity"`
	SSHPrivateKey string `json:"ssh_private_key"`
	SSHPublicKey  string `json:"ssh_public_key"`
}

// Backend is one way of talking to the Bitwarden vault.
type Backend interface {
	EnsureUnlocked() error
	FindByRepoID(repoID string) (*Note, error)
	FindByRepoURL(url string) (*Note, error)
	CreateNote(n *Note) error
}

// CheckInstalled verifies at least one supported Bitwarden CLI is on PATH.
func CheckInstalled() error {
	if installed("bw") || installed("rbw") {
		return nil
	}
	return errors.New(installInstructions)
}

func installed(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// NoteName is the Bitwarden item name for a repo's note.
func NoteName(repoID string) string { return "keywarden/" + repoID }

func parseNote(notes string) (*Note, error) {
	var n Note
	if err := json.Unmarshal([]byte(notes), &n); err != nil {
		return nil, fmt.Errorf("parse keywarden note body: %w", err)
	}
	return &n, nil
}

// NewClient selects the backend for this process: KEYWARDEN_VAULT=bw|rbw
// forces one, otherwise rbw is preferred when installed and bw is the
// fallback. rbw serves every operation it is selected for, writes included —
// its items are login entries rather than Secure Notes, which keywarden does
// not distinguish, and notes written by either CLI are readable by the other.
func NewClient() Backend {
	switch os.Getenv("KEYWARDEN_VAULT") {
	case "bw":
		return newBWBackend()
	case "rbw":
		return newRBWBackend()
	}
	if installed("rbw") {
		return newRBWBackend()
	}
	return newBWBackend()
}
