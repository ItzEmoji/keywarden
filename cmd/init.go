package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"

	"keywarden/internal/crypto"
	"keywarden/internal/gitrepo"
	"keywarden/internal/giturl"
	"keywarden/internal/repo"
	"keywarden/internal/sshkey"
	"keywarden/internal/vault"
)

var initCmd = &cobra.Command{
	Use:   "init <git-remote-url>",
	Short: "Initialize a keywarden secrets repository on a Git remote",
	Args:  cobra.ExactArgs(1),
	RunE:  runInit,
}

func init() { rootCmd.AddCommand(initCmd) }

const readmeContent = `# Secrets repository

Managed by keywarden. Every file ending in .age is encrypted with age;
the decryption key lives in a Bitwarden item. Never commit plaintext.
`

const gitignoreContent = `# keywarden: defense in depth — common plaintext key names must never land here
id_rsa
id_ecdsa
id_ed25519
*.pem
*.key
*.env
`

const deployKeyInstructions = `
Add this deploy key (WITH WRITE ACCESS) to your Git host for %s:

  %s

GitHub: repo Settings -> Deploy keys -> Add deploy key (check "Allow write access")
GitLab: project Settings -> Repository -> Deploy keys (check "Grant write permissions")

Press Enter when the key is registered... `

func runInit(cmd *cobra.Command, args []string) error {
	url := args[0]

	if err := giturl.ValidateRemote(url); err != nil {
		return err
	}
	if err := vault.CheckInstalled(); err != nil {
		return err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return errors.New("git is not installed; install it (https://git-scm.com/downloads) and re-run keywarden init")
	}

	vlt := vault.New()
	if err := vlt.EnsureUnlocked(); err != nil {
		return err
	}

	// Try to reach an existing remote: first with the user's own git access,
	// then with a deploy key from a previous init of this URL (second machine).
	r, cleanupClone, cloneErr := gitrepo.CloneTemp(url, "")
	if cloneErr != nil {
		if note, err := vlt.FindByRepoURL(url); err == nil {
			r, cleanupClone, cloneErr = gitrepo.CloneTemp(url, note.SSHPrivateKey)
		}
	}

	if cloneErr == nil {
		defer cleanupClone()
		if meta, err := repo.Read(r.Dir); err == nil {
			note, err := vlt.FindByRepoID(meta.ID)
			if err != nil {
				return fmt.Errorf("repository at %s is initialized (id %s) but its vault item is missing — restore it or re-create the repo: %w", url, meta.ID, err)
			}
			pub, err := deployPublicKey(note)
			if err != nil {
				return err
			}
			cmd.Printf("Already initialized.\n  repo id:    %s\n  deploy key: %s\n", meta.ID, pub)
			return nil
		}
		empty, err := isEffectivelyEmpty(r.Dir)
		if err != nil {
			return err
		}
		if !empty {
			return fmt.Errorf("remote %s is not empty and is not a keywarden repository; refusing to initialize over existing content", url)
		}
	} else {
		var err error
		r, cleanupClone, err = gitrepo.InitTemp(url)
		if err != nil {
			return err
		}
		defer cleanupClone()
	}

	note, err := ensureNote(cmd, vlt, url)
	if err != nil {
		return err
	}
	recipient, err := crypto.RecipientOf(note.AgeIdentity)
	if err != nil {
		return err
	}
	meta := &repo.Metadata{ID: note.RepoID, Recipient: recipient, Version: 1}

	if err := repo.Write(r.Dir, meta); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(r.Dir, "README.md"), []byte(readmeContent), 0o644); err != nil {
		return fmt.Errorf("write README: %w", err)
	}
	if err := os.WriteFile(filepath.Join(r.Dir, ".gitignore"), []byte(gitignoreContent), 0o644); err != nil {
		return fmt.Errorf("write .gitignore: %w", err)
	}
	if err := r.CommitAll("keywarden: initialize repository"); err != nil {
		return err
	}

	pub, err := deployPublicKey(note)
	if err != nil {
		return err
	}
	cmd.Printf(deployKeyInstructions, url, pub)
	_, _ = bufio.NewReader(cmd.InOrStdin()).ReadString('\n')

	if err := r.Push(note.SSHPrivateKey); err != nil {
		return fmt.Errorf(`push failed: %w

Your keys are safe in Bitwarden (item %q) — nothing is lost.
Register the deploy key shown above, then re-run:  keywarden init %s`,
			err, vault.ItemName(url), url)
	}

	cmd.Printf("\nInitialized keywarden repository.\n  remote:  %s\n  repo id: %s\n\nNext steps:\n  keywarden add ssh ~/.ssh/id_ed25519 %s keys/\n  keywarden use ssh %s keys/id_ed25519.age\n", url, note.RepoID, url, url)
	return nil
}

// ensureNote finds the existing note for this URL (resuming an interrupted
// init) or generates fresh keys and stores them in Bitwarden. The note is
// durably stored and verified before anything is pushed to the repo.
func ensureNote(cmd *cobra.Command, vlt *vault.Client, url string) (*vault.Note, error) {
	existing, err := vlt.FindByRepoURL(url)
	if err == nil {
		cmd.Println("Reusing existing keys from Bitwarden for this repository URL.")
		return existing, nil
	}
	if !errors.Is(err, vault.ErrNoteNotFound) {
		return nil, err
	}

	cmd.Println("Generating age identity and deploy SSH key...")
	id, err := crypto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	kp, err := sshkey.Generate(deployKeyComment)
	if err != nil {
		return nil, err
	}
	repoID, err := repo.NewID()
	if err != nil {
		return nil, err
	}

	cmd.Println("Storing private keys in Bitwarden...")
	note := &vault.Note{
		RepoID:        repoID,
		RepoURL:       url,
		AgeIdentity:   id.Private,
		SSHPrivateKey: kp.PrivatePEM,
	}
	if err := vlt.Create(note); err != nil {
		return nil, err
	}
	return note, nil
}

// isEffectivelyEmpty reports whether dir contains nothing but .git.
func isEffectivelyEmpty(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.Name() != ".git" {
			return false, nil
		}
	}
	return true, nil
}
