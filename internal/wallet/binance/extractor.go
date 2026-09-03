package binance

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

func Extract(levelDBDir, browser, profile string) ([]wallet.VaultRecord, []wallet.Warning, error) {
	db, err := leveldb.OpenFile(levelDBDir, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return nil, nil, fmt.Errorf("open copied Binance LevelDB: %w", err)
	}
	defer db.Close()

	value, err := db.Get([]byte(StorageKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, fmt.Errorf("no Binance %s record found", StorageKey)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read Binance %s: %w", StorageKey, err)
	}
	raw, err := decodeStoredVault(value)
	if err != nil {
		return nil, nil, err
	}
	record, err := wallet.NewVaultRecord(Name, browser, profile, Format, raw)
	if err != nil {
		return nil, nil, err
	}
	if _, err := Parse(record.RawVault); err != nil {
		return nil, nil, err
	}
	return []wallet.VaultRecord{record}, nil, nil
}

func decodeStoredVault(value []byte) ([]byte, error) {
	if len(value) == 0 {
		return nil, fmt.Errorf("Binance %s record is empty", StorageKey)
	}
	if value[0] != '"' {
		if !json.Valid(value) {
			return nil, fmt.Errorf("Binance %s record is not valid JSON", StorageKey)
		}
		return append([]byte(nil), value...), nil
	}
	var encoded string
	if err := json.Unmarshal(value, &encoded); err != nil || encoded == "" || !json.Valid([]byte(encoded)) {
		return nil, fmt.Errorf("Binance %s string does not contain valid Vault JSON", StorageKey)
	}
	return []byte(encoded), nil
}
