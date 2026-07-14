// Package bitwarden stores keywarden's per-repository key material in a
// Bitwarden vault. Reads prefer the rbw agent (answers in milliseconds over a
// user-only Unix socket); writes prefer the official bw CLI (creates real
// Secure Notes). Session material lives in process memory or the rbw agent —
// never on disk, never printed.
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

// Client routes vault reads to the fastest available backend and writes to
// the one that produces real Secure Notes. KEYWARDEN_VAULT=bw|rbw forces a
// single backend for every operation.
type Client struct {
	read  Backend
	write Backend
	bw    *bwBackend
}

// NewClient picks backends: KEYWARDEN_VAULT=bw|rbw forces one for everything;
// otherwise reads go to rbw when installed (fast agent) and writes go to bw
// when installed (real Secure Notes), each falling back to the other.
func NewClient() *Client {
	bw := newBWBackend()
	c := &Client{read: bw, write: bw, bw: bw}
	switch os.Getenv("KEYWARDEN_VAULT") {
	case "bw":
		return c
	case "rbw":
		r := newRBWBackend()
		c.read, c.write = r, r
		return c
	}
	if installed("rbw") {
		c.read = newRBWBackend()
		if !installed("bw") {
			c.write = c.read
		}
	}
	return c
}

// EnsureUnlocked makes the read backend usable (the write backend unlocks
// lazily inside CreateNote, so read-only commands never pay for it).
func (c *Client) EnsureUnlocked() error { return c.read.EnsureUnlocked() }

// Status reports the official bw CLI's vault status.
func (c *Client) Status() (string, error) { return c.bw.Status() }

// FindByRepoID returns the note named keywarden/<repoID>.
func (c *Client) FindByRepoID(repoID string) (*Note, error) { return c.read.FindByRepoID(repoID) }

// FindByRepoURL returns the note whose repo_url addresses the same repo as url.
func (c *Client) FindByRepoURL(url string) (*Note, error) { return c.read.FindByRepoURL(url) }

// CreateNote stores n via the write backend and verifies it reads back. When
// reads are served by rbw but the write went through bw, rbw's local database
// is refreshed so the new note is immediately visible.
func (c *Client) CreateNote(n *Note) error {
	if c.write != c.read {
		if err := c.write.EnsureUnlocked(); err != nil {
			return err
		}
	}
	if err := c.write.CreateNote(n); err != nil {
		return err
	}
	if r, ok := c.read.(*rbwBackend); ok && c.write != c.read {
		r.synced = false // force a fresh sync even if one already ran
		r.syncQuiet()
	}
	return nil
}
