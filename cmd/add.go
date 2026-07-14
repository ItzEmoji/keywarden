package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"keywarden/internal/bitwarden"
	"keywarden/internal/crypto"
	"keywarden/internal/repo"
)

var addCmd = &cobra.Command{
	Use:   "add",
	Short: "Add an encrypted secret to a repository",
}

var addSSHCmd = &cobra.Command{
	Use:   "ssh <source-file> <repo-url> <dest-path>",
	Short: "Encrypt an SSH key file and push it to the secrets repository",
	Args:  cobra.ExactArgs(3),
	RunE:  runAddSSH,
}

func init() {
	addCmd.AddCommand(addSSHCmd)
	rootCmd.AddCommand(addCmd)
}

func runAddSSH(cmd *cobra.Command, args []string) error {
	source, url, dest := args[0], args[1], args[2]

	plaintext, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read source file: %w", err)
	}
	if !looksLikePrivateKey(plaintext) {
		cmd.PrintErrln("warning: source does not look like a private key; encrypting it anyway")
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
	rel, err := repo.ResolveDest(r.Dir, source, dest)
	if err != nil {
		return err
	}

	ciphertext, err := crypto.Encrypt(plaintext, meta.Recipient)
	if err != nil {
		return err
	}
	full := filepath.Join(r.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}
	if err := os.WriteFile(full, ciphertext, 0o644); err != nil {
		return fmt.Errorf("write encrypted file: %w", err)
	}

	if err := r.CommitAll("keywarden: add " + rel); err != nil {
		return err
	}
	if err := r.Push(note.SSHPrivateKey); err != nil {
		return err
	}

	cmd.Printf("Added %s (encrypted) to %s.\nReminder: the plaintext original still exists at %s — delete it yourself when you are ready.\n", rel, url, source)
	return nil
}
