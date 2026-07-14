// Package gitrepo shells out to git for temp-dir clones, commits, and pushes.
// Network operations authenticate with a repo's deploy key via an ephemeral
// key file that is zeroed and removed immediately after use.
package gitrepo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"keywarden/internal/cleanup"
)

// Repo is a working clone in a temporary directory.
type Repo struct {
	Dir string
	URL string
}

func runGit(dir string, env []string, args ...string) error {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tempDir creates a 0700 scratch dir whose removal is also registered with the
// signal-cleanup registry, so Ctrl-C never leaves clones behind.
func tempDir() (string, func(), error) {
	dir, err := os.MkdirTemp("", "keywarden-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	remove := cleanup.Register(func() { _ = os.RemoveAll(dir) })
	return dir, remove, nil
}

// CloneTemp clones url into a fresh temp dir. Empty deployKeyPEM means the
// user's own git/SSH configuration is used. Callers must call the returned
// cleanup function.
func CloneTemp(url, deployKeyPEM string) (*Repo, func(), error) {
	dir, remove, err := tempDir()
	if err != nil {
		return nil, nil, err
	}
	err = WithDeployKey(deployKeyPEM, func(env []string) error {
		return runGit("", env, "clone", url, dir)
	})
	if err != nil {
		remove()
		return nil, nil, fmt.Errorf("clone %s: %w", url, err)
	}
	return &Repo{Dir: dir, URL: url}, remove, nil
}

// InitTemp creates a fresh repository in a temp dir with origin set to url.
func InitTemp(url string) (*Repo, func(), error) {
	dir, remove, err := tempDir()
	if err != nil {
		return nil, nil, err
	}
	if err := runGit("", nil, "init", "-b", "main", dir); err != nil {
		remove()
		return nil, nil, err
	}
	if err := runGit(dir, nil, "remote", "add", "origin", url); err != nil {
		remove()
		return nil, nil, err
	}
	return &Repo{Dir: dir, URL: url}, remove, nil
}

// CommitAll stages everything and commits as the keywarden author, so commits
// work even on machines with no git identity configured.
func (r *Repo) CommitAll(message string) error {
	if err := runGit(r.Dir, nil, "add", "-A"); err != nil {
		return err
	}
	return runGit(r.Dir, nil,
		"-c", "user.name=keywarden", "-c", "user.email=keywarden@localhost",
		"commit", "-m", message)
}

// Push pushes the current branch to origin using the deploy key.
func (r *Repo) Push(deployKeyPEM string) error {
	return WithDeployKey(deployKeyPEM, func(env []string) error {
		return runGit(r.Dir, env, "push", "-u", "origin", "HEAD")
	})
}

// WithDeployKey writes pem to an ephemeral 0600 file for the duration of fn,
// then overwrites it with zeros and removes it. This is the single place a
// private key touches disk: OpenSSH cannot read keys from memory across a
// process boundary. Empty pem calls fn(nil), inheriting the caller's env.
func WithDeployKey(pem string, fn func(env []string) error) error {
	if pem == "" {
		return fn(nil)
	}
	dir, err := os.MkdirTemp("", "keywarden-key-*")
	if err != nil {
		return fmt.Errorf("create key temp dir: %w", err)
	}
	path := filepath.Join(dir, "deploy_key")
	remove := cleanup.Register(func() {
		if info, statErr := os.Stat(path); statErr == nil {
			_ = os.WriteFile(path, make([]byte, info.Size()), 0o600)
		}
		_ = os.RemoveAll(dir)
	})
	defer remove()
	if err := os.WriteFile(path, []byte(pem), 0o600); err != nil {
		return fmt.Errorf("write deploy key: %w", err)
	}
	env := append(os.Environ(),
		"GIT_SSH_COMMAND=ssh -i "+path+" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new")
	return fn(env)
}
