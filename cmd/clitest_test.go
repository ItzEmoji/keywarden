package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
	t.Setenv("KEYWARDEN_VAULT", "bw")
}

// setupEnvRBW additionally puts the fake rbw on PATH (sharing state with the
// fake bw) and clears the override, so NewClient auto-selects rbw for every
// operation — the configuration a machine with rbw installed now runs in.
func setupEnvRBW(t *testing.T) {
	t.Helper()
	setupEnv(t)
	dir := testutil.BuildFakeRBW(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KEYWARDEN_VAULT", "")
	t.Setenv("FAKE_RBW_LOCKED", "")
	t.Setenv("FAKE_RBW_UNLOCK_FAILS", "")
}

// noteWrittenByRBW reports whether the stored keywarden item came from rbw:
// fakebw writes the bw item JSON (carrying a secure-note "type"), fakerbw
// writes only {name, notes}.
func noteWrittenByRBW(t *testing.T) bool {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(os.Getenv("FAKE_BW_DIR"), "item-*.json"))
	if len(files) == 0 {
		t.Fatal("no keywarden item was written to the vault")
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var it map[string]any
	if err := json.Unmarshal(b, &it); err != nil {
		t.Fatal(err)
	}
	_, isSecureNote := it["type"]
	return !isSecureNote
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
