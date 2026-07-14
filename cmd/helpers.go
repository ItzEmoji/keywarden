package cmd

import (
	"errors"
	"fmt"
	"strings"

	"keywarden/internal/bitwarden"
	"keywarden/internal/gitrepo"
	"keywarden/internal/giturl"
	"keywarden/internal/repo"
)

// openRepo locates the repo's Bitwarden note and clones the repo to a temp
// dir. It prefers the deploy key (found by URL); if the URL is not in any
// note — e.g. written in a different form — it falls back to the user's own
// git access and then looks the note up by the cloned repo's id.
func openRepo(bw *bitwarden.Client, url string) (*bitwarden.Note, *gitrepo.Repo, func(), error) {
	if err := giturl.ValidateRemote(url); err != nil {
		return nil, nil, nil, err
	}
	note, err := bw.FindByRepoURL(url)
	if err != nil && !errors.Is(err, bitwarden.ErrNoteNotFound) {
		return nil, nil, nil, err
	}
	noteErr := err

	var deployErr error
	if note != nil {
		r, done, cerr := gitrepo.CloneTemp(url, note.SSHPrivateKey)
		if cerr == nil {
			return note, r, done, nil
		}
		deployErr = cerr
	}

	r, done, err := gitrepo.CloneTemp(url, "")
	if err != nil {
		if deployErr != nil {
			return nil, nil, nil, fmt.Errorf(`cannot reach %s
  with the repo's deploy key:  %v
  with your own git access:    %v
If the deploy key is not registered on the Git host yet, run 'keywarden init %s' to display it`,
				url, deployErr, err, url)
		}
		return nil, nil, nil, fmt.Errorf(`cannot reach %s: %v
No keywarden note in Bitwarden matches this URL (%v),
so keywarden fell back to your own git access, which also failed`, url, err, noteErr)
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
