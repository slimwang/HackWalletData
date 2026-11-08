// Package phantom reads Phantom's vault: each seed sealed under a master key, itself sealed under the password.
package phantom

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "phantom"
	ExtensionID = "bfnaelmomeimhlpmgjnjophhpkkoljpa"
	Storage     = browser.LocalExtensionSettings
	Format      = "phantom-encrypted-storage-v1"

	encryptionKeyName = ".phantom-labs.encryption.encryptionKey"
	seedKeyPrefix     = ".phantom-labs.vault.seed."
)

// Extract returns one vault per seed, each carrying the master-key record it needs; a seed it cannot parse is
// skipped rather than failing the others.
func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	encryptionKey, err := db.Get([]byte(encryptionKeyName), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, fmt.Errorf("%w: no %s record", vault.ErrNotFound, encryptionKeyName)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", encryptionKeyName, err)
	}
	if !json.Valid(encryptionKey) {
		return nil, nil, fmt.Errorf("%s is not valid JSON", encryptionKeyName)
	}

	var (
		vaults  []jsontext.Value
		skipped []error
	)
	iter := db.NewIterator(util.BytesPrefix([]byte(seedKeyPrefix)), nil)
	defer iter.Release()
	for iter.Next() {
		seedKey := string(iter.Key())
		raw, err := seedVault(encryptionKey, seedKey, bytes.Clone(iter.Value()))
		if err != nil {
			skipped = append(skipped, fmt.Errorf("seed %q: %w", seedKey, err))
			continue
		}
		vaults = append(vaults, raw)
	}
	if err := iter.Error(); err != nil {
		return nil, nil, fmt.Errorf("read seeds: %w", err)
	}
	if len(vaults) == 0 {
		return nil, skipped, fmt.Errorf("%w: no supported seed record", vault.ErrNotFound)
	}
	return vaults, skipped, nil
}

func seedVault(encryptionKey []byte, seedKey string, seed []byte) (jsontext.Value, error) {
	if !json.Valid(seed) {
		return nil, errors.New("not valid JSON")
	}
	raw, err := json.Marshal(envelope{
		EncryptionKeyStorageKey: encryptionKeyName,
		EncryptionKey:           encryptionKey,
		SeedStorageKey:          seedKey,
		Seed:                    seed,
	})
	if err != nil {
		return nil, err
	}
	if _, err := parse(raw); err != nil {
		return nil, fmt.Errorf("unsupported: %w", err)
	}
	return raw, nil
}

// Parse decodes a raw Phantom vault without a password.
func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}
