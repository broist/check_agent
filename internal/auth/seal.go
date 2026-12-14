package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// sealKey derives a purpose-bound AES-256 key from the server secret.
func sealKey(serverSecret, purpose string) []byte {
	mac := hmac.New(sha256.New, []byte(serverSecret))
	mac.Write([]byte("monitorozo-seal-v1:" + purpose))
	return mac.Sum(nil)
}

// Seal encrypts a small secret (e.g. the TOTP key) for storage in the database.
func Seal(serverSecret, purpose, plaintext string) (string, error) {
	block, err := aes.NewCipher(sealKey(serverSecret, purpose))
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte(purpose))
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

// ErrUnseal means the stored value cannot be decrypted: it was sealed with
// another server secret (session_secret changed) or it is corrupted.
var ErrUnseal = errors.New("sealed value cannot be decrypted (was session_secret changed?)")

// Unseal reverses Seal.
func Unseal(serverSecret, purpose, sealed string) (string, error) {
	data, err := base64.RawStdEncoding.DecodeString(sealed)
	if err != nil {
		return "", ErrUnseal
	}
	block, err := aes.NewCipher(sealKey(serverSecret, purpose))
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) < aead.NonceSize() {
		return "", ErrUnseal
	}
	plaintext, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte(purpose))
	if err != nil {
		return "", ErrUnseal
	}
	return string(plaintext), nil
}
