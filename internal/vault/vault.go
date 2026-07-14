// Package vault stores keywarden's per-repository key material in a Bitwarden
// vault through the rbw CLI. One login item per repository, named
// "keywarden - <normalized-url>", carries everything: the repo id as the
// username, the age secret key as the password, and the deploy key as the
// notes. Secrets live in the rbw agent — never on disk, never printed.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"keywarden/internal/giturl"
)

const installInstructions = `rbw is not installed.

Install it:
  nix profile install nixpkgs#rbw
then register and log in:
  rbw register && rbw login
and re-run keywarden.`

// ErrNoteNotFound is returned when no keywarden item matches; check with errors.Is.
var ErrNoteNotFound = errors.New("no keywarden item found in Bitwarden")

// Note is the private material keywarden holds for one repository.
type Note struct {
	RepoID        string
	RepoURL       string
	AgeIdentity   string
	SSHPrivateKey string
}

// ItemName is the vault item name for a repo URL. The URL is normalized, so
// every spelling of the same remote names the same item.
func ItemName(url string) string { return "keywarden - " + giturl.Normalize(url) }

// repoURLOf is the inverse of ItemName.
func repoURLOf(itemName string) string {
	return strings.TrimPrefix(itemName, "keywarden - ")
}

// CheckInstalled verifies rbw is on PATH.
func CheckInstalled() error {
	if _, err := exec.LookPath("rbw"); err != nil {
		return errors.New(installInstructions)
	}
	return nil
}

// Client talks to the rbw agent. Reads answer from rbw's local database in
// milliseconds; on a miss the client syncs once and retries, so an item
// created on another machine is still found.
type Client struct {
	timeout time.Duration
	synced  bool
}

// New returns a client with the default non-interactive timeout.
func New() *Client { return &Client{timeout: 30 * time.Second} }

func (c *Client) run(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "rbw", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("rbw %s failed: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// EnsureUnlocked asks the rbw agent whether it is unlocked and runs an
// interactive unlock (pinentry) if not.
func (c *Client) EnsureUnlocked() error {
	if _, err := c.run("unlocked"); err == nil {
		return nil
	}
	cmd := exec.Command("rbw", "unlock")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("rbw unlock failed (if this device is not registered yet, run 'rbw register' then 'rbw login'): %w", err)
	}
	return nil
}

// syncQuiet refreshes rbw's local database, at most once per process.
// Errors are ignored: a failed sync only means reads see slightly stale data.
func (c *Client) syncQuiet() {
	if c.synced {
		return
	}
	c.synced = true
	_, _ = c.run("sync")
}

// rawEntry is the JSON rbw prints for `get --raw`.
type rawEntry struct {
	Name string `json:"name"`
	Data struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"data"`
	Notes string `json:"notes"`
}

// get fetches one item by exact name and maps rbw's fields onto a Note.
func (c *Client) get(name string) (*Note, error) {
	out, err := c.run("get", name, "--raw")
	if err != nil {
		return nil, err
	}
	var e rawEntry
	if err := json.Unmarshal(out, &e); err != nil {
		return nil, fmt.Errorf("parse rbw get output for %s: %w", name, err)
	}
	return &Note{
		RepoID:        e.Data.Username,
		RepoURL:       repoURLOf(e.Name),
		AgeIdentity:   e.Data.Password,
		SSHPrivateKey: restoreKey(e.Notes),
	}, nil
}

// restoreKey undoes rbw's trimming of the note: rbw stores the notes field
// with trailing whitespace stripped, but an OpenSSH PEM must end in a newline
// to parse. Re-adding it makes the key round-trip byte-for-byte.
func restoreKey(notes string) string {
	if notes == "" || strings.HasSuffix(notes, "\n") {
		return notes
	}
	return notes + "\n"
}

// FindByRepoURL returns the item naming this repo, syncing once on a miss.
func (c *Client) FindByRepoURL(url string) (*Note, error) {
	name := ItemName(url)
	n, err := c.get(name)
	if err != nil && !c.synced {
		c.syncQuiet()
		n, err = c.get(name)
	}
	if err != nil {
		return nil, fmt.Errorf("%w named %q (rbw: %v — try 'rbw sync')", ErrNoteNotFound, name, err)
	}
	return n, nil
}

// nameForID scans the keywarden items for one whose username is repoID.
// `rbw list --fields name,user` answers in a single call.
func (c *Client) nameForID(repoID string) string {
	out, err := c.run("list", "--fields", "name,user")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		name, user, ok := strings.Cut(line, "\t")
		if ok && user == repoID && strings.HasPrefix(name, "keywarden - ") {
			return name
		}
	}
	return ""
}

// FindByRepoID returns the item whose username is repoID, syncing once on a
// miss. Used when a repo was cloned with the user's own git access and only
// its id is known.
func (c *Client) FindByRepoID(repoID string) (*Note, error) {
	name := c.nameForID(repoID)
	if name == "" && !c.synced {
		c.syncQuiet()
		name = c.nameForID(repoID)
	}
	if name == "" {
		return nil, fmt.Errorf("%w for repo id %s (try 'rbw sync')", ErrNoteNotFound, repoID)
	}
	return c.get(name)
}

// Create stores n as an rbw login item and verifies it reads back — callers
// must not push encrypted data until this succeeds. rbw's add contract is
// "first stdin line is the password, the remainder is the note", so the age
// key and the deploy key land in their own fields.
func (c *Client) Create(n *Note) error {
	name := ItemName(n.RepoURL)
	if strings.ContainsAny(n.AgeIdentity, "\r\n") {
		return errors.New("age identity must be a single line")
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "rbw", "add", name, n.RepoID)
	cmd.Stdin = strings.NewReader(n.AgeIdentity + "\n" + n.SSHPrivateKey)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("rbw add %q failed: %v: %s", name, err, strings.TrimSpace(stderr.String()))
	}

	c.synced = false // the item was just written; make a miss re-sync
	got, err := c.FindByRepoURL(n.RepoURL)
	if err != nil {
		return fmt.Errorf("verify created item: %w", err)
	}
	if got.AgeIdentity != n.AgeIdentity || got.SSHPrivateKey != n.SSHPrivateKey || got.RepoID != n.RepoID {
		return fmt.Errorf("vault item %q did not read back with the material we stored", name)
	}
	return nil
}
