package bitwarden

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"keywarden/internal/giturl"
)

// bwBackend talks to the official Bitwarden CLI (bw). The vault session key
// is held in process memory only and passed to child bw processes via their
// environment — never written to disk, never printed.
type bwBackend struct {
	session string
	timeout time.Duration
}

var _ Backend = (*bwBackend)(nil)

func newBWBackend() *bwBackend { return &bwBackend{timeout: 30 * time.Second} }

// run executes a non-interactive bw command with a timeout.
func (c *bwBackend) run(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bw", args...)
	cmd.Env = os.Environ()
	if c.session != "" {
		cmd.Env = append(cmd.Env, "BW_SESSION="+c.session)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("bw %s failed: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Status returns bw's vault status: unauthenticated, locked, or unlocked.
func (c *bwBackend) Status() (string, error) {
	out, err := c.run("status")
	if err != nil {
		return "", err
	}
	var s struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(out, &s); err != nil {
		return "", fmt.Errorf("parse bw status output: %w", err)
	}
	return s.Status, nil
}

// EnsureUnlocked makes the vault usable: it reuses a valid BW_SESSION from the
// environment, or walks the user through login/unlock on their TTY.
func (c *bwBackend) EnsureUnlocked() error {
	if env := os.Getenv("BW_SESSION"); env != "" {
		c.session = env
		if s, err := c.Status(); err == nil && s == "unlocked" {
			return nil
		}
		c.session = "" // stale session; fall through to interactive flow
	}
	s, err := c.Status()
	if err != nil {
		return err
	}
	switch s {
	case "unlocked":
		return nil
	case "unauthenticated":
		if err := c.interactive("login"); err != nil {
			return fmt.Errorf("bitwarden login failed: %w", err)
		}
		return c.unlock()
	case "locked":
		return c.unlock()
	default:
		return fmt.Errorf("unexpected bw status %q", s)
	}
}

// interactive runs bw with the user's TTY so every auth method works.
func (c *bwBackend) interactive(args ...string) error {
	cmd := exec.Command("bw", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// unlock prompts for the master password and captures the raw session key.
func (c *bwBackend) unlock() error {
	cmd := exec.Command("bw", "unlock", "--raw")
	cmd.Stdin, cmd.Stderr = os.Stdin, os.Stderr
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bitwarden unlock failed: %w", err)
	}
	c.session = strings.TrimSpace(out.String())
	if c.session == "" {
		return errors.New("bw unlock returned an empty session key")
	}
	return nil
}

type listItem struct {
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

func (c *bwBackend) listKeywardenItems() ([]listItem, error) {
	out, err := c.run("list", "items", "--search", "keywarden/")
	if err != nil {
		return nil, err
	}
	var items []listItem
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("parse bw list output: %w", err)
	}
	return items, nil
}

// FindByRepoID returns the note named keywarden/<repoID>.
func (c *bwBackend) FindByRepoID(repoID string) (*Note, error) {
	items, err := c.listKeywardenItems()
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if it.Name == NoteName(repoID) {
			return parseNote(it.Notes)
		}
	}
	return nil, fmt.Errorf("%w for repo id %s", ErrNoteNotFound, repoID)
}

// FindByRepoURL returns the first keywarden note whose repo_url addresses the
// same repository as url (spelling differences like ssh vs https, case, or a
// .git suffix don't matter). Used when the repo cannot be cloned (and thus its
// id read) yet.
func (c *bwBackend) FindByRepoURL(url string) (*Note, error) {
	items, err := c.listKeywardenItems()
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if n, perr := parseNote(it.Notes); perr == nil && giturl.Same(n.RepoURL, url) {
			return n, nil
		}
	}
	return nil, fmt.Errorf("%w for repo url %s", ErrNoteNotFound, url)
}

// CreateNote stores n as a Secure Note and verifies it reads back before
// returning — callers must not push encrypted data until this succeeds.
func (c *bwBackend) CreateNote(n *Note) error {
	notes, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("marshal note: %w", err)
	}
	item := map[string]any{
		"type":       2, // secure note
		"name":       NoteName(n.RepoID),
		"notes":      string(notes),
		"secureNote": map[string]any{"type": 0},
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("marshal bw item: %w", err)
	}
	if _, err := c.run("create", "item", base64.StdEncoding.EncodeToString(raw)); err != nil {
		return fmt.Errorf("create bitwarden note: %w", err)
	}
	got, err := c.FindByRepoID(n.RepoID)
	if err != nil {
		return fmt.Errorf("verify created note: %w", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		return errors.New("bitwarden note verification failed: stored identity does not match")
	}
	return nil
}
