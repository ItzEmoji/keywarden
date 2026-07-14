// Package repo defines the on-disk layout of a keywarden secrets repository:
// public metadata under .keywarden/ and the path rules for encrypted files.
package repo

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MetadataDir is the repo subdirectory holding keywarden's public metadata.
const MetadataDir = ".keywarden"

const metadataFile = "repo.json"

// Metadata is the public, committed identity of a keywarden repository.
type Metadata struct {
	ID        string `json:"id"`
	Recipient string `json:"recipient"`
	Version   int    `json:"version"`
}

// NewID returns a random 128-bit identifier as lowercase hex.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate repo id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Write stores metadata at <dir>/.keywarden/repo.json.
func Write(dir string, m *Metadata) error {
	metaDir := filepath.Join(dir, MetadataDir)
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", MetadataDir, err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal repo metadata: %w", err)
	}
	path := filepath.Join(metaDir, metadataFile)
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Read loads metadata from <dir>/.keywarden/repo.json.
func Read(dir string) (*Metadata, error) {
	path := filepath.Join(dir, MetadataDir, metadataFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("not a keywarden repository (missing %s/%s): %w", MetadataDir, metadataFile, err)
	}
	var m Metadata
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("not a keywarden repository (invalid %s/%s): %w", MetadataDir, metadataFile, err)
	}
	if m.ID == "" || m.Recipient == "" {
		return nil, fmt.Errorf("not a keywarden repository (incomplete %s/%s)", MetadataDir, metadataFile)
	}
	return &m, nil
}

// SafeJoin joins rel onto repoDir, rejecting paths that escape the repo.
func SafeJoin(repoDir, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("path must be relative to the repository, got absolute %q", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes the repository: %q", rel)
	}
	return filepath.Join(repoDir, clean), nil
}

// ResolveDest turns the user-supplied destination into a repo-relative slash
// path for the encrypted file, applying the naming rules:
//   - trailing slash or existing directory: append the source filename + .age
//   - otherwise: use dest as the filename, appending .age if missing
//
// It rejects absolute paths, escapes ("..") and writes into .keywarden/.
func ResolveDest(repoDir, sourcePath, dest string) (string, error) {
	trailingSlash := strings.HasSuffix(dest, "/")
	full, err := SafeJoin(repoDir, dest)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(repoDir, full)
	if err != nil {
		return "", fmt.Errorf("resolve destination %q: %w", dest, err)
	}
	if first := strings.Split(filepath.ToSlash(rel), "/")[0]; first == MetadataDir {
		return "", fmt.Errorf("cannot store secrets under %s/ (reserved for keywarden metadata)", MetadataDir)
	}
	if info, statErr := os.Stat(full); trailingSlash || (statErr == nil && info.IsDir()) {
		rel = filepath.Join(rel, filepath.Base(sourcePath))
	}
	if !strings.HasSuffix(rel, ".age") {
		rel += ".age"
	}
	return filepath.ToSlash(rel), nil
}
