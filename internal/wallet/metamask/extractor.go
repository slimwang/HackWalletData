package metamask

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

type keyringController struct {
	Vault json.RawMessage `json:"vault"`
}

type extensionState struct {
	KeyringController json.RawMessage `json:"KeyringController"`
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
		rawVaults := extractRawVaults(string(iter.Key()), iter.Value())
		for _, rawVault := range rawVaults {
			record, err := wallet.NewVaultRecord(Name, browser, profile, Format, rawVault)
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
	}
	if err := iter.Error(); err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, nil, errors.New("no supported MetaMask Vault record found")
	}
	return records, nil, nil
}

func extractRawVaults(key string, value []byte) [][]byte {
	switch key {
	case "KeyringController":
		if raw, ok := vaultFromController(value); ok {
			return [][]byte{raw}
		}
	case "data":
		var state extensionState
		if err := json.Unmarshal(value, &state); err != nil || len(state.KeyringController) == 0 {
			return nil
		}
		if raw, ok := vaultFromController(state.KeyringController); ok {
			return [][]byte{raw}
		}
	}
	return nil
}

func vaultFromController(value []byte) ([]byte, bool) {
	var controller keyringController
	if err := json.Unmarshal(value, &controller); err != nil || len(controller.Vault) == 0 {
		return nil, false
	}

	if controller.Vault[0] == '"' {
		var encoded string
		if err := json.Unmarshal(controller.Vault, &encoded); err != nil || encoded == "" {
			return nil, false
		}
		return []byte(encoded), true
	}
	return append([]byte(nil), controller.Vault...), true
}
