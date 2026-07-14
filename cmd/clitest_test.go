package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"keywarden/internal/testutil"
)

// setupEnv puts the fake bw on PATH and points it at a fresh state dir.
func setupEnv(t *testing.T) {
	t.Helper()
	dir := testutil.BuildFakeBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_BW_DIR", t.TempDir())
	t.Setenv("FAKE_BW_STATUS", "unlocked")
	t.Setenv("BW_SESSION", "")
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
