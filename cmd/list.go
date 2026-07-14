package cmd

import (
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"keywarden/internal/bitwarden"
	"keywarden/internal/repo"
)

var listCmd = &cobra.Command{
	Use:   "list <repo-url>",
	Short: "List the encrypted secrets stored in a repository",
	Args:  cobra.ExactArgs(1),
	RunE:  runList,
}

func init() { rootCmd.AddCommand(listCmd) }

func runList(cmd *cobra.Command, args []string) error {
	url := args[0]

	// The deploy key in Bitwarden may be the only access this machine has to
	// the repo, so list authenticates exactly like add/use/status.
	bw := bitwarden.NewClient()
	if err := bw.EnsureUnlocked(); err != nil {
		return err
	}
	_, r, done, err := openRepo(bw, url)
	if err != nil {
		return err
	}
	defer done()

	if _, err := repo.Read(r.Dir); err != nil {
		return err
	}

	count, err := countAndPrintSecrets(cmd.OutOrStdout(), r.Dir)
	if err != nil {
		return err
	}
	if count == 0 {
		cmd.Println("no secrets stored yet")
	} else {
		cmd.Printf("%d secret(s)\n", count)
	}
	return nil
}

// countAndPrintSecrets walks dir and writes one line per *.age file to w
// (pass io.Discard to only count). Walk order is lexical, so output is stable.
func countAndPrintSecrets(w io.Writer, dir string) (int, error) {
	count := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == repo.MetadataDir {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".age") {
			rel, rerr := filepath.Rel(dir, path)
			if rerr != nil {
				return rerr
			}
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			fmt.Fprintf(w, "%s  (%d bytes)\n", filepath.ToSlash(rel), info.Size())
			count++
		}
		return nil
	})
	return count, err
}
