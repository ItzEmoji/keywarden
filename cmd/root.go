package cmd

import "github.com/spf13/cobra"

var rootCmd = &cobra.Command{
	Use:          "keywarden",
	Short:        "keywarden stores age-encrypted secrets in Git; keys live in Bitwarden",
	Long:         "keywarden is a stateless secrets manager: every command takes the repository's\nGit URL, clones it to a temporary directory, works, and cleans up.\nAll private key material lives only in your Bitwarden vault.",
	SilenceUsage: true,
}

// Execute runs the root command. Subcommands attach themselves in their init().
func Execute() error {
	return rootCmd.Execute()
}
