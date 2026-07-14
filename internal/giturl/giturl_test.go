package giturl_test

import (
	"strings"
	"testing"

	"keywarden/internal/giturl"
)

func TestNormalizeEquivalentForms(t *testing.T) {
	want := "github.com/itzemoji/key-test"
	forms := []string{
		"git@github.com:ItzEmoji/key-test.git",
		"git@github.com:itzemoji/key-test",
		"ssh://git@github.com/ItzEmoji/key-test.git",
		"https://github.com/ItzEmoji/Key-Test.git",
		"https://github.com/itzemoji/key-test",
		"github.com/ItzEmoji/key-test",
	}
	for _, f := range forms {
		if got := giturl.Normalize(f); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", f, got, want)
		}
	}
}

func TestNormalizeLocalPathUnchanged(t *testing.T) {
	for _, p := range []string{"/tmp/x/remote.git", "../rel/remote.git"} {
		if got := giturl.Normalize(p); got != p {
			t.Errorf("Normalize(%q) = %q, want unchanged", p, got)
		}
	}
}

func TestValidateRemoteAcceptsRealForms(t *testing.T) {
	valid := []string{
		"git@github.com:me/repo.git",
		"ssh://git@github.com/me/repo.git",
		"https://github.com/me/repo.git",
		t.TempDir(), // existing local path
	}
	for _, u := range valid {
		if err := giturl.ValidateRemote(u); err != nil {
			t.Errorf("ValidateRemote(%q): %v", u, err)
		}
	}
}

func TestValidateRemoteRejectsSchemelessWithSuggestion(t *testing.T) {
	err := giturl.ValidateRemote("github.com/itzemoji/key-test")
	if err == nil {
		t.Fatal("scheme-less remote URL must be rejected")
	}
	if !strings.Contains(err.Error(), "git@github.com:itzemoji/key-test.git") {
		t.Fatalf("error must suggest the SSH form, got: %v", err)
	}
}

func TestValidateRemoteRejectsMissingLocalPath(t *testing.T) {
	if err := giturl.ValidateRemote("/does/not/exist"); err == nil {
		t.Fatal("nonexistent local path must be rejected")
	}
}
