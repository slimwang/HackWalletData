package coinbase

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

var ErrPasswordMismatch = errors.New("password did not decrypt Coinbase Vault")

type DecryptedState struct {
	Secrets map[string]string
}

func Decrypt(parsed ParsedVault, password string) (DecryptedState, error) {
	state := DecryptedState{Secrets: make(map[string]string)}
	mnemonicAccounts := 0
	for _, secret := range parsed.Secrets {
		if !strings.HasPrefix(secret.AccountID, "mnemonic/") {
			continue
		}
		mnemonicAccounts++
		key := pbkdf2.Key([]byte(password), secret.Salt, Iterations, 32, sha256.New)
		block, err := aes.NewCipher(key)
		if err != nil {
			return DecryptedState{}, fmt.Errorf("initialize AES: %w", err)
		}
		gcm, err := cipher.NewGCMWithNonceSize(block, len(secret.IV))
		if err != nil {
			return DecryptedState{}, fmt.Errorf("initialize AES-GCM: %w", err)
		}
		plaintext, err := gcm.Open(nil, secret.IV, secret.Data, nil)
		if err != nil {
			continue
		}
		state.Secrets[secret.AccountID] = string(plaintext)
	}
	if mnemonicAccounts == 0 {
		return DecryptedState{}, errors.New("Coinbase Vault contains no mnemonic account")
	}
	if len(state.Secrets) == 0 {
		return DecryptedState{}, ErrPasswordMismatch
	}
	return state, nil
}
