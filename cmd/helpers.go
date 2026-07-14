package cmd

import (
	"errors"
	"fmt"
	"strings"

	"keywarden/internal/gitrepo"
	"keywarden/internal/giturl"
	"keywarden/internal/repo"
	"keywarden/internal/sshkey"
	"keywarden/internal/vault"
)

// openRepo locates the repo's Bitwarden note and clones the repo to a temp
// dir. It prefers the deploy key (found by URL); if the URL is not in any
// note — e.g. written in a different form — it falls back to the user's own
// git access and then looks the note up by the cloned repo's id.
func openRepo(vlt *vault.Client, url string) (*vault.Note, *gitrepo.Repo, func(), error) {
	if err := giturl.ValidateRemote(url); err != nil {
		return nil, nil, nil, err
	}
	note, err := vlt.FindByRepoURL(url)
	if err != nil && !errors.Is(err, vault.ErrNoteNotFound) {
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
	note, err = vlt.FindByRepoID(meta.ID)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return note, r, done, nil
}

// deployKeyComment labels the generated deploy key wherever it surfaces.
const deployKeyComment = "keywarden-deploy"

// deployPublicKey derives the repo's deploy public key from the private half
// held in the vault; only the private key is stored.
func deployPublicKey(note *vault.Note) (string, error) {
	pub, err := sshkey.PublicOf(note.SSHPrivateKey, deployKeyComment)
	if err != nil {
		return "", fmt.Errorf("vault item for %s holds an unusable deploy key: %w", note.RepoURL, err)
	}
	return pub, nil
}

// looksLikePrivateKey is a heuristic sanity check for `add ssh` sources.
func looksLikePrivateKey(b []byte) bool {
	return strings.Contains(string(b), "PRIVATE KEY-----")
}
