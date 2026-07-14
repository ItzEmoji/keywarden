package crypto_test

import (
	"strings"
	"testing"

	"keywarden/internal/crypto"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	if !strings.HasPrefix(id.Private, "AGE-SECRET-KEY-1") {
		t.Fatalf("private key has wrong prefix: %q", id.Private[:20])
	}
	if !strings.HasPrefix(id.Recipient, "age1") {
		t.Fatalf("recipient has wrong prefix: %q", id.Recipient)
	}

	plaintext := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsuper secret\n")
	ct, err := crypto.Encrypt(plaintext, id.Recipient)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if strings.Contains(string(ct), "super secret") {
		t.Fatal("ciphertext contains plaintext")
	}

	pt, err := crypto.Decrypt(ct, id.Private)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(pt) != string(plaintext) {
		t.Fatalf("round trip mismatch: got %q", pt)
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	id1, _ := crypto.GenerateIdentity()
	id2, _ := crypto.GenerateIdentity()
	ct, err := crypto.Encrypt([]byte("data"), id1.Recipient)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := crypto.Decrypt(ct, id2.Private); err == nil {
		t.Fatal("Decrypt with wrong identity should fail")
	}
}

func TestEncryptBadRecipientFails(t *testing.T) {
	if _, err := crypto.Encrypt([]byte("x"), "not-a-recipient"); err == nil {
		t.Fatal("Encrypt with invalid recipient should fail")
	}
}

func TestRecipientOf(t *testing.T) {
	id, _ := crypto.GenerateIdentity()
	rec, err := crypto.RecipientOf(id.Private)
	if err != nil {
		t.Fatalf("RecipientOf: %v", err)
	}
	if rec != id.Recipient {
		t.Fatalf("derived recipient %q != generated %q", rec, id.Recipient)
	}
	if _, err := crypto.RecipientOf("garbage"); err == nil {
		t.Fatal("RecipientOf with garbage should fail")
	}
}
