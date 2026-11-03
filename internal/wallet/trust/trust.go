// Package trust reads Trust Wallet's vault: Wallet Core StoredKeys, listed by a vault that the password opens.
package trust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
)

const (
	Name        = "trust"
	ExtensionID = "egjidjbpglichdcondbcbdnbeeppgdph"
	Format      = "trust-wallet-extension-v2"

	//nolint:gosec // G101: a storage key name, not a credential.
	passwordKDFKey   = "trust:pbkdf2"
	vaultKey         = "trust:vault"
	walletListPrefix = "trust:wallets:"
	storeKey         = "trust:store"
	passkeyVaultKey  = "passkey:vault"
	passkeyKDFKey    = "trust:passkeys:pbkdf2"
)

// Wallet is Trust Wallet in the wallet registry.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() vault.StorageKind { return vault.LocalExtensionSettings }
func (Wallet) Format() string             { return Format }

// Extract gathers every record recovery needs into one vault. A wallet list or StoredKey it cannot read is
// skipped, since the others may still recover.
func (Wallet) Extract(db *leveldb.DB) ([]json.RawMessage, []error, error) {
	records := make(map[string]json.RawMessage)
	if err := readFixedRecords(db, records); err != nil {
		return nil, nil, err
	}
	skipped, err := readWalletLists(db, records)
	if err != nil {
		return nil, skipped, err
	}
	raw, err := json.Marshal(envelope{Records: records})
	if err != nil {
		return nil, skipped, err
	}
	if _, err := parse(raw); err != nil {
		return nil, skipped, err
	}
	return []json.RawMessage{raw}, skipped, nil
}

// readFixedRecords copies the password KDF and the vault, which every Trust Wallet holds, and the store and
// passkey bridge, which only some do.
func readFixedRecords(db *leveldb.DB, records map[string]json.RawMessage) error {
	for _, key := range []string{passwordKDFKey, vaultKey} {
		found, err := readRecord(db, records, key)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no %s record", vault.ErrNone, key)
		}
	}
	for _, key := range []string{storeKey, passkeyVaultKey, passkeyKDFKey} {
		if _, err := readRecord(db, records, key); err != nil {
			return err
		}
	}
	return nil
}

func readRecord(db *leveldb.DB, records map[string]json.RawMessage, key string) (bool, error) {
	value, err := db.Get([]byte(key), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", key, err)
	}
	if !json.Valid(value) {
		return false, fmt.Errorf("%s is not valid JSON", key)
	}
	records[key] = value
	return true, nil
}

// readWalletLists copies each wallet list and the StoredKeys it names; at least one list must be readable.
func readWalletLists(db *leveldb.DB, records map[string]json.RawMessage) ([]error, error) {
	var skipped []error
	found := false
	iter := db.NewIterator(util.BytesPrefix([]byte(walletListPrefix)), nil)
	defer iter.Release()
	for iter.Next() {
		key := string(iter.Key())
		value := bytes.Clone(iter.Value())
		walletIDs, err := decodeWalletList(value)
		if err != nil {
			skipped = append(skipped, fmt.Errorf("wallet list %q: %w", key, err))
			continue
		}
		found = true
		records[key] = value
		skipped = append(skipped, readStoredKeys(db, records, walletIDs, key)...)
	}
	if err := iter.Error(); err != nil {
		return skipped, fmt.Errorf("read wallet lists: %w", err)
	}
	if !found {
		return skipped, fmt.Errorf("no %s record", walletListPrefix)
	}
	return skipped, nil
}

func readStoredKeys(db *leveldb.DB, records map[string]json.RawMessage, walletIDs []string, listKey string) []error {
	var skipped []error
	for _, walletID := range walletIDs {
		stored, err := db.Get([]byte(walletID), nil)
		if err != nil {
			skipped = append(skipped, fmt.Errorf("StoredKey %q named by %q: %w", walletID, listKey, err))
			continue
		}
		if !json.Valid(stored) {
			skipped = append(skipped, fmt.Errorf("StoredKey %q is not valid JSON", walletID))
			continue
		}
		records[walletID] = stored
	}
	return skipped
}

// decodeWalletList returns the StoredKey IDs a wallet list holds, refusing an empty one.
func decodeWalletList(value []byte) ([]string, error) {
	decoded, err := keyring.Unquote(value)
	if err != nil {
		return nil, err
	}
	var walletIDs []string
	if err := json.Unmarshal(decoded, &walletIDs); err != nil || len(walletIDs) == 0 {
		return nil, errors.New("invalid or empty")
	}
	return walletIDs, nil
}

func (Wallet) Parse(raw json.RawMessage) (vault.Encrypted, error) {
	return parse(raw)
}
