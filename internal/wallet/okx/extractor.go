package okx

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
		return nil, nil, fmt.Errorf("open copied OKX LevelDB: %w", err)
	}
	defer db.Close()

	storageKey, controller, err := readController(db)
	if err != nil {
		return nil, nil, err
	}
	deviceContext, deviceErr := currentDeviceContext()
	envelope, err := json.Marshal(rawVaultEnvelope{
		StorageKey: storageKey, KeyringController: controller, DeviceContext: deviceContext,
	})
	if err != nil {
		return nil, nil, err
	}
	record, err := wallet.NewVaultRecord(Name, browser, profile, Format, envelope)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := Parse(record.RawVault)
	if err != nil {
		return nil, nil, err
	}
	if err := validateRequiredDeviceContext(parsed); err != nil {
		if deviceErr != nil {
			return nil, nil, fmt.Errorf("%w: %w", err, deviceErr)
		}
		return nil, nil, err
	}
	return []wallet.VaultRecord{record}, nil, nil
}

func readController(db *leveldb.DB) (string, json.RawMessage, error) {
	var lastErr error
	for _, key := range []string{"KeyringController", "backupKeyring"} {
		value, err := db.Get([]byte(key), nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", nil, fmt.Errorf("read OKX %s: %w", key, err)
		}
		var controller keyringController
		if err := json.Unmarshal(value, &controller); err != nil {
			lastErr = fmt.Errorf("invalid OKX %s record: %w", key, err)
			continue
		}
		if _, err := decodeVaultV2(controller.VaultV2); err != nil {
			lastErr = err
			continue
		}
		return key, append(json.RawMessage(nil), value...), nil
	}
	if lastErr != nil {
		return "", nil, lastErr
	}
	return "", nil, errors.New("no supported OKX KeyringController or backupKeyring record found")
}

func validateRequiredDeviceContext(parsed ParsedVault) error {
	if !parsed.EnableRandom {
		return nil
	}
	_, err := randomPassword(parsed)
	return err
}
