// Package giturl compares and validates git remote URLs. The same repository
// can be written many ways (scp-like, ssh://, https://, with or without .git);
// keywarden must treat all spellings as one identity when matching Bitwarden
// notes, and must reject strings git would silently treat as local paths.
package giturl

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	schemeRe  = regexp.MustCompile(`^(ssh|https?|git|file)://`)
	scpLikeRe = regexp.MustCompile(`^([\w.-]+)@([\w.-]+):(.+)$`)
	// hostish matches things like "github.com/owner/repo" — a remote the user
	// meant to address but that git would interpret as a local directory.
	hostishRe = regexp.MustCompile(`^([\w-]+(?:\.[\w-]+)+)/(\S+?)(?:\.git)?/?$`)
)

// Normalize reduces the many spellings of a remote URL to a canonical
// lowercase "host/path" form so URLs addressing the same repository compare
// equal. Strings that are not remote URLs (local paths) are returned verbatim.
func Normalize(raw string) string {
	url := strings.TrimSpace(raw)
	var hostPath string
	switch {
	case schemeRe.MatchString(url):
		rest := url[strings.Index(url, "://")+3:]
		if at := strings.LastIndex(rest, "@"); at != -1 {
			rest = rest[at+1:]
		}
		hostPath = rest
	case scpLikeRe.MatchString(url):
		m := scpLikeRe.FindStringSubmatch(url)
		hostPath = m[2] + "/" + m[3]
	case hostishRe.MatchString(url):
		hostPath = url
	default:
		return url
	}
	hostPath = strings.TrimSuffix(hostPath, "/")
	hostPath = strings.TrimSuffix(hostPath, ".git")
	return strings.ToLower(hostPath)
}

// Same reports whether two URL spellings address the same repository.
func Same(a, b string) bool { return Normalize(a) == Normalize(b) }

// ValidateRemote rejects strings that git would not treat as a remote:
// anything without a scheme or scp-like syntax that is not an existing local
// path. The error suggests the SSH form the user probably meant.
func ValidateRemote(url string) error {
	if schemeRe.MatchString(url) || scpLikeRe.MatchString(url) {
		return nil
	}
	if _, err := os.Stat(url); err == nil {
		return nil // existing local repository path
	}
	if m := hostishRe.FindStringSubmatch(url); m != nil {
		return fmt.Errorf("%q is not a git URL — git would treat it as a local directory.\nDid you mean:  git@%s:%s.git", url, m[1], m[2])
	}
	return fmt.Errorf("%q is not a valid git remote URL and no local repository exists at that path", url)
}
