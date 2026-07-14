// Package crypto wraps age so that all encryption and decryption happens in
// process memory — plaintext never transits pipes, temp files, or an external
// age binary.
package crypto

import (
	"bytes"
	"fmt"
	"io"

	"filippo.io/age"
)

// Identity is an age X25519 key pair in string form.
type Identity struct {
	Private   string // AGE-SECRET-KEY-1...
	Recipient string // age1...
}

// GenerateIdentity creates a fresh age key pair.
func GenerateIdentity() (*Identity, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, fmt.Errorf("generate age identity: %w", err)
	}
	return &Identity{Private: id.String(), Recipient: id.Recipient().String()}, nil
}

// Encrypt encrypts plaintext to a single age recipient, entirely in memory.
func Encrypt(plaintext []byte, recipient string) ([]byte, error) {
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, fmt.Errorf("parse age recipient %q: %w", recipient, err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return nil, fmt.Errorf("start age encryption: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("age encryption: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finish age encryption: %w", err)
	}
	return buf.Bytes(), nil
}

// Decrypt decrypts ciphertext with a private age identity, entirely in memory.
func Decrypt(ciphertext []byte, privateKey string) ([]byte, error) {
	id, err := age.ParseX25519Identity(privateKey)
	if err != nil {
		return nil, fmt.Errorf("parse age identity: %w", err)
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		return nil, fmt.Errorf("age decryption (wrong key or corrupt file?): %w", err)
	}
	pt, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("age decryption: %w", err)
	}
	return pt, nil
}

// RecipientOf derives the public recipient from a private identity. Used by
// `status` to verify the repo's recipient matches the key in Bitwarden.
func RecipientOf(privateKey string) (string, error) {
	id, err := age.ParseX25519Identity(privateKey)
	if err != nil {
		return "", fmt.Errorf("parse age identity: %w", err)
	}
	return id.Recipient().String(), nil
}
