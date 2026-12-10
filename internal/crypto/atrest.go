package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/scrypt"
)

type encryptedEnvelope struct {
	KDF        string `json:"kdf"`
	Cipher     string `json:"cipher"`
	SaltB64    string `json:"salt_b64"`
	NonceB64   string `json:"nonce_b64"`
	Ciphertext string `json:"ciphertext_b64"`
}

// EncryptAtRest encrypts plaintext using scrypt (N=32768, r=8, p=1) + AES-256-GCM
// so sensitive posture records, CBOMs, or CA keys can be stored encrypted on disk.
func EncryptAtRest(plaintext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase is required for at-rest encryption")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	env := encryptedEnvelope{
		KDF:        "scrypt(N=32768,r=8,p=1)",
		Cipher:     "AES-256-GCM",
		SaltB64:    base64.StdEncoding.EncodeToString(salt),
		NonceB64:   base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(env, "", "  ")
}

// DecryptAtRest decrypts a JSON envelope produced by EncryptAtRest.
func DecryptAtRest(encJSON []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase is required to decrypt")
	}
	var env encryptedEnvelope
	if err := json.Unmarshal(encJSON, &env); err != nil {
		return nil, fmt.Errorf("parse encrypted envelope: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	key, err := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("decryption failed: invalid passphrase or tampered ciphertext")
	}
	return plain, nil
}
