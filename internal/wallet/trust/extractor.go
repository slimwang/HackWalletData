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
	for _, key := range []string{PasswordKDFStorageKey, VaultStorageKey} {
		value, err := db.Get([]byte(key), nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			return nil, nil, fmt.Errorf("no Trust Wallet %s record found", key)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read Trust Wallet %s: %w", key, err)
		}
		if !json.Valid(value) {
			return nil, nil, fmt.Errorf("Trust Wallet %s is not valid JSON", key)
		}
		records[key] = append(json.RawMessage(nil), value...)
	}
	for _, key := range []string{StoreStorageKey, PasskeyVaultStorageKey, PasskeyKDFStorageKey} {
		value, err := db.Get([]byte(key), nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read Trust Wallet %s: %w", key, err)
		}
		if !json.Valid(value) {
			return nil, nil, fmt.Errorf("Trust Wallet %s is not valid JSON", key)
		}
		records[key] = append(json.RawMessage(nil), value...)
	}

	var warnings []wallet.Warning
	foundList := false
	iter := db.NewIterator(nil, nil)
	for iter.Next() {
		key := string(iter.Key())
		if !strings.HasPrefix(key, WalletIDsKeyPrefix) {
			continue
		}
		value := append([]byte(nil), iter.Value()...)
		decoded, err := decodeStoredJSON(value)
		if err != nil {
			warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("wallet list %q is invalid: %v", key, err)))
			continue
		}
		var walletIDs []string
		if err := json.Unmarshal(decoded, &walletIDs); err != nil || len(walletIDs) == 0 {
			warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("wallet list %q is invalid or empty", key)))
			continue
		}
		foundList = true
		records[key] = value
		for _, walletID := range walletIDs {
			stored, err := db.Get([]byte(walletID), nil)
			if err != nil {
				warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("StoredKey %q referenced by %q could not be read: %v", walletID, key, err)))
				continue
			}
			if !json.Valid(stored) {
				warnings = append(warnings, extractionWarning(browser, profile, fmt.Sprintf("StoredKey %q is not valid JSON", walletID)))
				continue
			}
			records[walletID] = append(json.RawMessage(nil), stored...)
		}
	}
	if err := iter.Error(); err != nil {
		iter.Release()
		return nil, warnings, fmt.Errorf("iterate copied Trust Wallet LevelDB: %w", err)
	}
	iter.Release()
	if !foundList {
		return nil, warnings, fmt.Errorf("no Trust Wallet %s record found", WalletIDsKeyPrefix)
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

func extractionWarning(browser, profile, detail string) wallet.Warning {
	return wallet.Warning{
		Code:    "trust_extraction_warning",
		Message: fmt.Sprintf("%s/%s/%s %s", browser, profile, Name, detail),
	}
}
