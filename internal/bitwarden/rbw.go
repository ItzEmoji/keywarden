package bitwarden

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"keywarden/internal/giturl"
)

// rbwBackend talks to the unofficial rbw CLI. Reads answer from rbw's local
// agent in milliseconds; on a miss the backend syncs once and retries, so a
// note created on another machine is still found.
type rbwBackend struct {
	timeout time.Duration
	synced  bool
}

var _ Backend = (*rbwBackend)(nil)

func newRBWBackend() *rbwBackend { return &rbwBackend{timeout: 30 * time.Second} }

func (r *rbwBackend) run(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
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
func (r *rbwBackend) EnsureUnlocked() error {
	if _, err := r.run("unlocked"); err == nil {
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
func (r *rbwBackend) syncQuiet() {
	if r.synced {
		return
	}
	r.synced = true
	_, _ = r.run("sync")
}

type rbwEntry struct {
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

func (r *rbwBackend) getNote(name string) (*Note, error) {
	out, err := r.run("get", name, "--raw")
	if err != nil {
		return nil, err
	}
	var e rbwEntry
	if err := json.Unmarshal(out, &e); err != nil {
		return nil, fmt.Errorf("parse rbw get output for %s: %w", name, err)
	}
	return parseNote(e.Notes)
}

func (r *rbwBackend) keywardenNames() ([]string, error) {
	out, err := r.run("list", "--fields", "name")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "keywarden/") {
			names = append(names, line)
		}
	}
	return names, nil
}

// FindByRepoID returns the note named keywarden/<repoID>, syncing once on a miss.
func (r *rbwBackend) FindByRepoID(repoID string) (*Note, error) {
	n, err := r.getNote(NoteName(repoID))
	if err != nil && !r.synced {
		r.syncQuiet()
		n, err = r.getNote(NoteName(repoID))
	}
	if err != nil {
		return nil, fmt.Errorf("%w for repo id %s (rbw: %v — try 'rbw sync')", ErrNoteNotFound, repoID, err)
	}
	return n, nil
}

func (r *rbwBackend) findByURL(url string) (*Note, error) {
	names, err := r.keywardenNames()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if n, gerr := r.getNote(name); gerr == nil && giturl.Same(n.RepoURL, url) {
			return n, nil
		}
	}
	return nil, nil
}

// FindByRepoURL returns the note addressing the same repo as url, syncing
// once on a miss.
func (r *rbwBackend) FindByRepoURL(url string) (*Note, error) {
	n, err := r.findByURL(url)
	if err != nil {
		return nil, err
	}
	if n == nil && !r.synced {
		r.syncQuiet()
		if n, err = r.findByURL(url); err != nil {
			return nil, err
		}
	}
	if n == nil {
		return nil, fmt.Errorf("%w for repo url %s (try 'rbw sync')", ErrNoteNotFound, url)
	}
	return n, nil
}

// CreateNote stores n as an rbw entry (login item with empty password; the
// note JSON goes in the notes field) and verifies it reads back. This is the
// default write path: keywarden reads only the notes body, so the item type
// does not matter, and bw reads these entries back fine.
func (r *rbwBackend) CreateNote(n *Note) error {
	notes, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("marshal note: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "rbw", "add", NoteName(n.RepoID))
	cmd.Stdin = strings.NewReader("\n" + string(notes)) // empty password line, then note body
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("rbw add failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	got, err := r.FindByRepoID(n.RepoID)
	if err != nil {
		return fmt.Errorf("verify created note: %w", err)
	}
	if got.AgeIdentity != n.AgeIdentity {
		return fmt.Errorf("rbw note verification failed: stored identity does not match")
	}
	return nil
}
