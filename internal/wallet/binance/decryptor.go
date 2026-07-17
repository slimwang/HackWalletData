package binance

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

var ErrPasswordMismatch = errors.New("password did not decrypt Binance Vault")

type DecryptedState struct {
	Plaintext []byte
}

func Decrypt(parsed ParsedVault, password string) (DecryptedState, error) {
	key := pbkdf2.Key([]byte(password), parsed.Salt, parsed.Iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize Binance AES: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(parsed.IV))
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize Binance AES-GCM: %w", err)
	}
	plaintext, err := gcm.Open(nil, parsed.IV, parsed.Data, nil)
	if err != nil {
		return DecryptedState{}, ErrPasswordMismatch
	}
	return DecryptedState{Plaintext: plaintext}, nil
}
