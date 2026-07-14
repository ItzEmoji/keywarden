// Package sshkey generates ed25519 SSH keys and loads decrypted keys into the
// user's running ssh-agent directly over SSH_AUTH_SOCK — plaintext keys never
// touch disk on the `use` path.
package sshkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// KeyPair holds a generated SSH key: OpenSSH-PEM private key and a single-line
// authorized_keys public entry.
type KeyPair struct {
	PrivatePEM string
	Public     string
}

// Generate creates a new ed25519 SSH key pair with the given comment.
func Generate(comment string) (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("convert public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment
	return &KeyPair{
		PrivatePEM: string(pem.EncodeToMemory(block)),
		Public:     pubLine,
	}, nil
}

// PublicOf derives the authorized_keys public entry from an OpenSSH private
// key, so only the private half needs storing in the vault.
func PublicOf(privatePEM, comment string) (string, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privatePEM))
	if err != nil {
		return "", fmt.Errorf("not a valid SSH private key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return line + " " + comment, nil
}

// LoadIntoAgent parses an OpenSSH private key and adds it to the agent at
// SSH_AUTH_SOCK. ttl > 0 sets the agent's lifetime constraint.
func LoadIntoAgent(privatePEM []byte, comment string, ttl time.Duration) error {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return errors.New(`SSH_AUTH_SOCK is not set: no running ssh-agent found.
Start one with:  eval "$(ssh-agent -s)"  and retry`)
	}
	raw, err := ssh.ParseRawPrivateKey(privatePEM)
	if err != nil {
		return fmt.Errorf("decrypted data is not a valid SSH private key: %w", err)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return fmt.Errorf("connect to ssh-agent at %s: %w", sock, err)
	}
	defer conn.Close()

	key := agent.AddedKey{PrivateKey: raw, Comment: comment}
	if ttl > 0 {
		key.LifetimeSecs = uint32(ttl / time.Second)
	}
	if err := agent.NewClient(conn).Add(key); err != nil {
		return fmt.Errorf("add key to ssh-agent: %w", err)
	}
	return nil
}
