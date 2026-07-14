package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"keywarden/internal/testutil"
)

// setupEnv puts the fake rbw on PATH and points it at a fresh, unlocked vault.
func setupEnv(t *testing.T) {
	t.Helper()
	dir := testutil.BuildFakeRBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_RBW_DIR", t.TempDir())
	t.Setenv("FAKE_RBW_LOCKED", "")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "")
}

// runCLI executes the root command in-process and returns combined output.
// stdin feeds interactive prompts (init's "press Enter").
func runCLI(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("keywarden %v: %v\noutput:\n%s", args, err, buf.String())
	}
	return buf.String()
}
