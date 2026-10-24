package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

func Extract(levelDBDir, browser, profile string) ([]wallet.VaultRecord, []wallet.Warning, error) {
	db, err := leveldb.OpenFile(levelDBDir, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return nil, nil, fmt.Errorf("open copied Trust Wallet LevelDB: %w", err)
	}
	defer db.Close()

	records := make(map[string]json.RawMessage)
	if err := readFixedRecords(db, records); err != nil {
		return nil, nil, err
	}
	warnings, err := readWalletLists(db, records, browser, profile)
	if err != nil {
		return nil, warnings, err
	}

	raw, err := json.Marshal(rawVaultEnvelope{Records: records})
	if err != nil {
		return nil, warnings, err
	}
	record, err := wallet.NewVaultRecord(Name, browser, profile, Format, raw)
	if err != nil {
		return nil, warnings, err
	}
	if _, err := Parse(record.RawVault); err != nil {
		return nil, warnings, err
	}
	record.Warnings = append(record.Warnings, warnings...)
	return []wallet.VaultRecord{record}, warnings, nil
}

func readRecord(db *leveldb.DB, records map[string]json.RawMessage, key string) (bool, error) {
	value, err := db.Get([]byte(key), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read Trust Wallet %s: %w", key, err)
	}
	if !json.Valid(value) {
		return false, fmt.Errorf("Trust Wallet %s is not valid JSON", key)
	}
	records[key] = append(json.RawMessage(nil), value...)
	return true, nil
}

func readFixedRecords(db *leveldb.DB, records map[string]json.RawMessage) error {
	for _, key := range []string{PasswordKDFStorageKey, VaultStorageKey} {
		found, err := readRecord(db, records, key)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no Trust Wallet %s record found", key)
		}
	}
	for _, key := range []string{StoreStorageKey, PasskeyVaultStorageKey, PasskeyKDFStorageKey} {
		if _, err := readRecord(db, records, key); err != nil {
			return err
		}
	}
	return nil
}

func readWalletLists(db *leveldb.DB, records map[string]json.RawMessage, browser, profile string) ([]wallet.Warning, error) {
	var warnings []wallet.Warning
	foundList := false
	iter := db.NewIterator(nil, nil)
	defer iter.Release()

	for iter.Next() {
		key := string(iter.Key())
		if !strings.HasPrefix(key, WalletIDsKeyPrefix) {
			continue
		}
		value := append([]byte(nil), iter.Value()...)
		walletIDs, detail := decodeWalletList(value, key)
		if detail != "" {
			warnings = append(warnings, extractionWarning(browser, profile, detail))
			continue
		}
		foundList = true
		records[key] = value
		warnings = append(warnings, readStoredKeys(db, records, walletIDs, key, browser, profile)...)
	}
	if err := iter.Error(); err != nil {
		return warnings, fmt.Errorf("iterate copied Trust Wallet LevelDB: %w", err)
	}
	if !foundList {
		return warnings, fmt.Errorf("no Trust Wallet %s record found", WalletIDsKeyPrefix)
	}
	return warnings, nil
}

// decodeWalletList returns the wallet IDs, or a warning detail describing why the list was rejected.
func decodeWalletList(value []byte, key string) ([]string, string) {
	decoded, err := decodeStoredJSON(value)
	if err != nil {
		return nil, fmt.Sprintf("wallet list %q is invalid: %v", key, err)
	}
	var walletIDs []string
	if err := json.Unmarshal(decoded, &walletIDs); err != nil || len(walletIDs) == 0 {
		return nil, fmt.Sprintf("wallet list %q is invalid or empty", key)
	}
	return walletIDs, ""
}

func readStoredKeys(db *leveldb.DB, records map[string]json.RawMessage, walletIDs []string, listKey, browser, profile string) []wallet.Warning {
	var warnings []wallet.Warning
	for _, walletID := range walletIDs {
		stored, err := db.Get([]byte(walletID), nil)
		if err != nil {
			warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("StoredKey %q referenced by %q could not be read: %v", walletID, listKey, err)))
			continue
		}
		if !json.Valid(stored) {
			warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("StoredKey %q is not valid JSON", walletID)))
			continue
		}
		records[walletID] = append(json.RawMessage(nil), stored...)
	}
	return warnings
}

func extractionWarning(browser, profile, detail string) wallet.Warning {
	return wallet.Warning{
		Code:    "trust_extraction_warning",
		Message: fmt.Sprintf("%s/%s/%s %s", browser, profile, Name, detail),
	}
}
