package cmd

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"keywarden/internal/bitwarden"
	"keywarden/internal/crypto"
	"keywarden/internal/repo"
)

var statusCmd = &cobra.Command{
	Use:   "status <repo-url>",
	Short: "Check the health of a keywarden repository and its Bitwarden note",
	Args:  cobra.ExactArgs(1),
	RunE:  runStatus,
}

func init() { rootCmd.AddCommand(statusCmd) }

func runStatus(cmd *cobra.Command, args []string) error {
	url := args[0]
	failed := false
	check := func(name string, err error) bool {
		if err != nil {
			failed = true
			cmd.Printf("FAIL %s: %v\n", name, err)
			return false
		}
		cmd.Printf("ok   %s\n", name)
		return true
	}

	if !check("bitwarden cli installed", bitwarden.CheckInstalled()) {
		return errors.New("status: FAILED")
	}
	bw := bitwarden.NewClient()
	if !check("bitwarden vault unlocked", bw.EnsureUnlocked()) {
		return errors.New("status: FAILED")
	}

	note, r, done, err := openRepo(bw, url)
	if !check("repository reachable and bitwarden note found", err) {
		return errors.New("status: FAILED")
	}
	defer done()

	meta, err := repo.Read(r.Dir)
	if !check("repository metadata valid", err) {
		return errors.New("status: FAILED")
	}

	rec, err := crypto.RecipientOf(note.AgeIdentity)
	if err == nil && rec != meta.Recipient {
		err = fmt.Errorf("repo recipient %s does not match the identity in Bitwarden (%s)", meta.Recipient, rec)
	}
	check("age identity matches repo recipient", err)

	if note.RepoURL != url {
		cmd.Printf("note stored repo url %q differs from %q (informational)\n", note.RepoURL, url)
	}

	count, err := countAndPrintSecrets(io.Discard, r.Dir)
	if check("secrets readable", err) {
		cmd.Printf("     %d secret(s) stored\n", count)
	}

	if failed {
		return errors.New("status: FAILED")
	}
	cmd.Println("status: OK")
	return nil
}
