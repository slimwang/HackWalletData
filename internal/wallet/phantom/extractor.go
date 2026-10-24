package phantom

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
		return nil, nil, fmt.Errorf("open copied Phantom LevelDB: %w", err)
	}
	defer db.Close()

	encryptionKey, err := db.Get([]byte(EncryptionKeyName), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, errors.New("no Phantom encryption-key record found")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read Phantom encryption-key record: %w", err)
	}
	if !json.Valid(encryptionKey) {
		return nil, nil, errors.New("Phantom encryption-key record is not valid JSON")
	}

	iter := db.NewIterator(nil, nil)
	defer iter.Release()
	var records []wallet.VaultRecord
	var warnings []wallet.Warning
	for iter.Next() {
		seedStorageKey := string(iter.Key())
		if !strings.HasPrefix(seedStorageKey, SeedStorageKeyPrefix) {
			continue
		}
		if !json.Valid(iter.Value()) {
			warnings = append(warnings, wallet.Warning{
				Code:    "phantom_seed_extraction_failed",
				Message: fmt.Sprintf("%s/%s/%s seed %q is not valid JSON", browser, profile, Name, seedStorageKey),
			})
			continue
		}
		envelope, err := json.Marshal(rawVaultEnvelope{
			EncryptionKeyStorageKey: EncryptionKeyName,
			EncryptionKey:           append(json.RawMessage(nil), encryptionKey...),
			SeedStorageKey:          seedStorageKey,
			Seed:                    append(json.RawMessage(nil), iter.Value()...),
		})
		if err != nil {
			return nil, nil, err
		}
		record, err := wallet.NewVaultRecord(Name, browser, profile, Format, envelope)
		if err != nil {
			return nil, nil, err
		}
		if _, err := Parse(record.RawVault); err != nil {
			warnings = append(warnings, wallet.Warning{
				Code:    "phantom_seed_extraction_failed",
				Message: fmt.Sprintf("%s/%s/%s seed %q is unsupported: %v", browser, profile, Name, seedStorageKey, err),
			})
			continue
		}
		records = append(records, record)
	}
	if err := iter.Error(); err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, warnings, errors.New("no supported Phantom seed record found")
	}
	return records, warnings, nil
}
