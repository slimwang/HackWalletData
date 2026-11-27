package trust

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/storedjson"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "trust"
	ExtensionID = "egjidjbpglichdcondbcbdnbeeppgdph"
	Storage     = browser.LocalExtensionSettings
	Format      = "trust-wallet-extension-v2"

	//nolint:gosec // G101: a storage key name, not a credential.
	passwordKDFKey   = "trust:pbkdf2"
	vaultKey         = "trust:vault"
	walletListPrefix = "trust:wallets:"
	storeKey         = "trust:store"
	passkeyVaultKey  = "passkey:vault"
	passkeyKDFKey    = "trust:passkeys:pbkdf2"
)

func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	entries := make(map[string]json.RawMessage)
	if err := readFixedEntries(db, entries); err != nil {
		return nil, nil, err
	}
	skipped, err := readWalletLists(db, entries)
	if err != nil {
		return nil, skipped, err
	}
	passkeyActive, err := readPasskeyActive(db)
	if err != nil {
		return nil, skipped, err
	}
	raw, err := json.Marshal(envelope{Entries: entries, PasskeyActive: passkeyActive})
	if err != nil {
		return nil, skipped, err
	}
	if _, err := parse(raw); err != nil {
		return nil, skipped, err
	}
	return []jsontext.Value{raw}, skipped, nil
}

func readFixedEntries(db *leveldb.DB, entries map[string]json.RawMessage) error {
	for _, key := range []string{passwordKDFKey, vaultKey} {
		found, err := readEntry(db, entries, key)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no %s entry", vault.ErrNotFound, key)
		}
	}
	for _, key := range []string{passkeyVaultKey, passkeyKDFKey} {
		if _, err := readEntry(db, entries, key); err != nil {
			return err
		}
	}
	return nil
}

func readEntry(db *leveldb.DB, entries map[string]json.RawMessage, key string) (bool, error) {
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
	entries[key] = value
	return true, nil
}

func readPasskeyActive(db *leveldb.DB) (*bool, error) {
	value, err := db.Get([]byte(storeKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", storeKey, err)
	}
	named, known := storeNamesPasskey(value)
	if !known {
		return nil, nil
	}
	return new(named), nil
}

func storeNamesPasskey(value []byte) (named, known bool) {
	decoded, err := storedjson.Unquote(value)
	if err != nil {
		return false, false
	}
	var persisted []json.RawMessage
	if err := json.Unmarshal(decoded, &persisted); err != nil || len(persisted) < 3 {
		return false, false
	}
	var state struct {
		Settings struct {
			PasskeyID json.RawMessage `json:"passkeyId"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(persisted[2], &state); err != nil {
		return false, false
	}
	passkeyID := strings.TrimSpace(string(state.Settings.PasskeyID))
	return passkeyID != "" && passkeyID != "null" && passkeyID != `""`, true
}

func readWalletLists(db *leveldb.DB, entries map[string]json.RawMessage) ([]error, error) {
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
		entries[key] = value
		skipped = append(skipped, readStoredKeys(db, entries, walletIDs, key)...)
	}
	if err := iter.Error(); err != nil {
		return skipped, fmt.Errorf("read wallet lists: %w", err)
	}
	if !found {
		return skipped, fmt.Errorf("no %s entry", walletListPrefix)
	}
	return skipped, nil
}

func readStoredKeys(db *leveldb.DB, entries map[string]json.RawMessage, walletIDs []string, listKey string) []error {
	var skipped []error
	for _, walletID := range walletIDs {
		stored, err := db.Get([]byte(walletID), nil)
		if err != nil {
			skipped = append(skipped, fmt.Errorf("StoredKey %q named by %q: %w", walletID, listKey, err))
			continue
		}
		minimal, err := minimalStoredKey(stored)
		if err != nil {
			skipped = append(skipped, fmt.Errorf("StoredKey %q: %w", walletID, err))
			continue
		}
		entries[walletID] = minimal
	}
	return skipped
}

var storedKeyFields = []string{"id", "type", "crypto"}

func minimalStoredKey(value []byte) (json.RawMessage, error) {
	decoded, err := storedjson.Unquote(value)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &fields); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	kept := make(map[string]json.RawMessage, len(storedKeyFields))
	for _, name := range storedKeyFields {
		if field, ok := fields[name]; ok {
			kept[name] = field
		}
	}
	return json.Marshal(kept)
}

func decodeWalletList(value []byte) ([]string, error) {
	decoded, err := storedjson.Unquote(value)
	if err != nil {
		return nil, err
	}
	var walletIDs []string
	if err := json.Unmarshal(decoded, &walletIDs); err != nil || len(walletIDs) == 0 {
		return nil, errors.New("invalid or empty")
	}
	return walletIDs, nil
}

func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}
