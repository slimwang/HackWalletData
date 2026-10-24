package coinbase

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

func Extract(levelDBDir, browser, profile string) ([]wallet.VaultRecord, []wallet.Warning, error) {
	db, err := leveldb.OpenFile(levelDBDir, &opt.Options{
		ReadOnly: true, ErrorIfMissing: true, Comparer: indexedDBComparer{},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("open copied Coinbase IndexedDB: %w", err)
	}
	defer db.Close()

	iter := db.NewIterator(nil, nil)
	defer iter.Release()
	seen := make(map[string]struct{})
	var records []wallet.VaultRecord
	for iter.Next() {
		if !isSecretsRecordKey(iter.Key()) || !bytes.Contains(iter.Value(), valuePropertyMarker) {
			continue
		}
		envelope, err := json.Marshal(rawVaultEnvelope{
			RecordKeyBase64:   base64.StdEncoding.EncodeToString(iter.Key()),
			RecordValueBase64: base64.StdEncoding.EncodeToString(iter.Value()),
		})
		if err != nil {
			return nil, nil, err
		}
		record, err := wallet.NewVaultRecord(Name, browser, profile, Format, envelope)
		if err != nil {
			return nil, nil, err
		}
		if _, err := Parse(record.RawVault); err != nil {
			continue
		}
		if _, ok := seen[record.RawSHA256]; ok {
			continue
		}
		seen[record.RawSHA256] = struct{}{}
		records = append(records, record)
	}
	if err := iter.Error(); err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, nil, errors.New("no supported Coinbase secrets-id record found")
	}
	return records, nil, nil
}
