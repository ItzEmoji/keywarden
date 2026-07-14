package cmd

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"keywarden/internal/bitwarden"
	"keywarden/internal/crypto"
	"keywarden/internal/repo"
	"keywarden/internal/sshkey"
)

var useCmd = &cobra.Command{
	Use:   "use",
	Short: "Decrypt a secret and use it without writing it to disk",
}

var useTTL time.Duration

var useSSHCmd = &cobra.Command{
	Use:   "ssh <repo-url> <encrypted-path>",
	Short: "Decrypt an SSH key and load it into the running ssh-agent",
	Args:  cobra.ExactArgs(2),
	RunE:  runUseSSH,
}

func init() {
	useSSHCmd.Flags().DurationVar(&useTTL, "ttl", 0, "agent lifetime for the key (e.g. 1h); 0 keeps it until the agent exits")
	useCmd.AddCommand(useSSHCmd)
	rootCmd.AddCommand(useCmd)
}

func runUseSSH(cmd *cobra.Command, args []string) error {
	url, encPath := args[0], args[1]

	if os.Getenv("SSH_AUTH_SOCK") == "" {
		return errors.New(`SSH_AUTH_SOCK is not set: no running ssh-agent found.
Start one with:  eval "$(ssh-agent -s)"  and retry.
keywarden never writes decrypted keys to disk, so an agent is required`)
	}

	bw := bitwarden.NewClient()
	if err := bw.EnsureUnlocked(); err != nil {
		return err
	}

	note, r, done, err := openRepo(bw, url)
	if err != nil {
		return err
	}
	defer done()

	meta, err := repo.Read(r.Dir)
	if err != nil {
		return err
	}

	full, err := repo.SafeJoin(r.Dir, encPath)
	if err != nil {
		return err
	}
	ciphertext, err := os.ReadFile(full)
	if err != nil {
		return fmt.Errorf("secret %s not found in %s — run 'keywarden list %s' to see what is stored: %w", encPath, url, url, err)
	}

	plaintext, err := crypto.Decrypt(ciphertext, note.AgeIdentity)
	if err != nil {
		return err
	}
	comment := fmt.Sprintf("keywarden:%s:%s", meta.ID, encPath)
	loadErr := sshkey.LoadIntoAgent(plaintext, comment, useTTL)
	for i := range plaintext { // best-effort wipe; Go's GC may still have copies
		plaintext[i] = 0
	}
	if loadErr != nil {
		return loadErr
	}

	if useTTL > 0 {
		cmd.Printf("Loaded %s into ssh-agent (expires in %s).\n", encPath, useTTL)
	} else {
		cmd.Printf("Loaded %s into ssh-agent.\n", encPath)
	}
	return nil
}
