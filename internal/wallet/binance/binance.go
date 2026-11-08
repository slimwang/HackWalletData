// Package binance reads Binance Wallet's vault, a MetaMask KeyringController vault under its own storage key.
package binance

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
	"github.com/slimwang/hackwalletdata/internal/wallet/storedjson"
)

const (
	Name        = "binance"
	ExtensionID = "cadiboklkpojfamcoggejbbdjcoiljjk"
	Storage     = browser.LocalExtensionSettings
	Format      = "binance-keyring-vault-v1"

	storageKey = "keyring-vault"
	// hdKeyring is the only keyring type that holds a mnemonic; imported private keys are skipped.
	hdKeyring = "hd"
)

// Extract reads the one keyring vault Binance Wallet keeps.
func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	value, err := db.Get([]byte(storageKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, fmt.Errorf("%w: no %s record", vault.ErrNotFound, storageKey)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", storageKey, err)
	}
	raw, err := storedjson.Unquote(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", storageKey, err)
	}
	if _, err := parse(raw); err != nil {
		return nil, nil, err
	}
	return []jsontext.Value{raw}, nil, nil
}

// Parse decodes a raw Binance Wallet vault without a password.
func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}

type parsedVault struct {
	cipher passworder.Vault
}

func parse(raw []byte) (parsedVault, error) {
	cipher, err := passworder.Parse(raw)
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

func (v parsedVault) Describe() vault.Description {
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers:         []vault.Layer{v.cipher.Layer("vault", vault.ParamsRecorded)},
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
