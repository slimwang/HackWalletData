// Package binance reads Binance Wallet's vault, a MetaMask KeyringController vault under its own storage key.
package binance

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
)

const (
	Name        = "binance"
	ExtensionID = "cadiboklkpojfamcoggejbbdjcoiljjk"
	Format      = "binance-keyring-vault-v1"

	storageKey = "keyring-vault"
	// hdKeyring is the only keyring type that holds a mnemonic; imported private keys are skipped.
	hdKeyring = "hd"
)

// Wallet is Binance Wallet in the wallet registry.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() vault.StorageKind { return vault.LocalExtensionSettings }
func (Wallet) Format() string             { return Format }

func (Wallet) Extract(db *leveldb.DB) ([]json.RawMessage, []error, error) {
	value, err := db.Get([]byte(storageKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, fmt.Errorf("%w: no %s record", vault.ErrNone, storageKey)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", storageKey, err)
	}
	raw, err := keyring.Unquote(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", storageKey, err)
	}
	if _, err := parse(raw); err != nil {
		return nil, nil, err
	}
	return []json.RawMessage{raw}, nil, nil
}

func (Wallet) Parse(raw json.RawMessage) (vault.Encrypted, error) {
	return parse(raw)
}

type parsedVault struct {
	cipher keyring.Vault
}

type inspection struct {
	KDF                string `json:"kdf"`
	Iterations         int    `json:"iterations"`
	Cipher             string `json:"cipher"`
	SaltBytes          int    `json:"salt_bytes"`
	IVBytes            int    `json:"iv_bytes"`
	DataBytes          int    `json:"data_bytes"`
	AuthenticatorBytes int    `json:"authenticator_bytes"`
}

func parse(raw json.RawMessage) (parsedVault, error) {
	cipher, err := keyring.ParseVault(raw)
	if err != nil {
		return parsedVault{}, err
	}
	if !strings.EqualFold(cipher.Algorithm, "PBKDF2") {
		return parsedVault{}, fmt.Errorf("unsupported KDF algorithm %q", cipher.Algorithm)
	}
	if cipher.Iterations <= 0 {
		return parsedVault{}, fmt.Errorf("invalid PBKDF2 iteration count %d", cipher.Iterations)
	}
	return parsedVault{cipher: cipher}, nil
}

func (v parsedVault) Inspect() any {
	return inspection{
		KDF:                "pbkdf2-sha256",
		Iterations:         v.cipher.Iterations,
		Cipher:             "aes-256-gcm",
		SaltBytes:          len(v.cipher.Salt),
		IVBytes:            len(v.cipher.IV),
		DataBytes:          len(v.cipher.Data),
		AuthenticatorBytes: 16,
	}
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	plaintext, err := v.cipher.Open(password)
	if err != nil {
		return nil, err
	}
	phrases, err := keyring.Mnemonics(plaintext, hdKeyring)
	if err != nil {
		return nil, err
	}
	return mnemonic.Valid(phrases)
}
