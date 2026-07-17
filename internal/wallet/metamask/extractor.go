package metamask

import (
	"encoding/json"
	"fmt"

	"github.com/slimwang/HackWalletData/internal/wallet"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

type keyringController struct {
	Vault string `json:"vault"`
}

func Extract(levelDBDir, browser, profile string) ([]wallet.VaultRecord, []wallet.Warning, error) {
	db, err := leveldb.OpenFile(levelDBDir, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return nil, nil, fmt.Errorf("open copied MetaMask LevelDB: %w", err)
	}
	defer db.Close()

	iter := db.NewIterator(nil, nil)
	defer iter.Release()
	var records []wallet.VaultRecord
	seen := make(map[string]struct{})
	for iter.Next() {
		if string(iter.Key()) != "KeyringController" {
			continue
		}
		var controller keyringController
		if err := json.Unmarshal(iter.Value(), &controller); err != nil || controller.Vault == "" {
			continue
		}
		record, err := wallet.NewVaultRecord(Name, browser, profile, Format, []byte(controller.Vault))
		if err != nil {
			return nil, nil, err
		}
		if _, err := Parse(record.RawVault); err != nil {
			return nil, nil, err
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
		return nil, nil, fmt.Errorf("no supported MetaMask Vault record found")
	}
	return records, nil, nil
}
