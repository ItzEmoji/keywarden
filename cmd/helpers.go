package cmd

import (
	"errors"
	"fmt"
	"strings"

	"keywarden/internal/bitwarden"
	"keywarden/internal/gitrepo"
	"keywarden/internal/repo"
)

// openRepo locates the repo's Bitwarden note and clones the repo to a temp
// dir. It prefers the deploy key (found by URL); if the URL is not in any
// note — e.g. written in a different form — it falls back to the user's own
// git access and then looks the note up by the cloned repo's id.
func openRepo(bw *bitwarden.Client, url string) (*bitwarden.Note, *gitrepo.Repo, func(), error) {
	note, err := bw.FindByRepoURL(url)
	if err != nil && !errors.Is(err, bitwarden.ErrNoteNotFound) {
		return nil, nil, nil, err
	}
	if note != nil {
		if r, done, cerr := gitrepo.CloneTemp(url, note.SSHPrivateKey); cerr == nil {
			return note, r, done, nil
		}
	}

	r, done, err := gitrepo.CloneTemp(url, "")
	if err != nil {
		return nil, nil, nil, err
	}
	meta, err := repo.Read(r.Dir)
	if err != nil {
		done()
		return nil, nil, nil, fmt.Errorf("%s: %w — run 'keywarden init %s' first", url, err, url)
	}
	note, err = bw.FindByRepoID(meta.ID)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return note, r, done, nil
}

// looksLikePrivateKey is a heuristic sanity check for `add ssh` sources.
func looksLikePrivateKey(b []byte) bool {
	return strings.Contains(string(b), "PRIVATE KEY-----")
}
