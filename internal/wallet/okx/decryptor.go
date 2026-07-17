package okx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/pbkdf2"
)

var ErrPasswordMismatch = errors.New("password did not decrypt OKX Vault")

type DecryptedState struct {
	Plaintext []byte
}

func Decrypt(parsed ParsedVault, password string) (DecryptedState, error) {
	if parsed.EnableRandom {
		devicePassword, err := randomPassword(parsed)
		if err != nil {
			return DecryptedState{}, err
		}
		password += devicePassword
	}
	var hashFactory func() hash.Hash
	switch parsed.Hash {
	case "SHA-256":
		hashFactory = sha256.New
	case "SHA-512":
		hashFactory = sha512.New
	default:
		return DecryptedState{}, fmt.Errorf("unsupported OKX PBKDF2 hash %q", parsed.Hash)
	}
	key := pbkdf2.Key([]byte(password), parsed.Salt, parsed.Iterations, 32, hashFactory)
	block, err := aes.NewCipher(key)
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize AES: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(parsed.IV))
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize AES-GCM: %w", err)
	}
	plaintext, err := gcm.Open(nil, parsed.IV, parsed.Data, nil)
	if err != nil {
		return DecryptedState{}, ErrPasswordMismatch
	}
	return DecryptedState{Plaintext: plaintext}, nil
}
