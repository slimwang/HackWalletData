// Package okx reads OKX Wallet's vault: a MetaMask-derived KeyringController vault that can be bound to the device.
package okx

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "okx"
	ExtensionID = "mcohilncbfahbmgdjkbpemcciiolgcge"
	Storage     = browser.LocalExtensionSettings
	Format      = "okx-keyring-controller-v2"
)

// controllerKeys hold the KeyringController: the live entry first, then the backup OKX keeps beside it.
var controllerKeys = []string{"KeyringController", "backupKeyring"}

// Extract records this machine's device facts beside the controller, as a device-bound vault cannot be
// unlocked anywhere else without them.
func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	storageKey, controller, err := readController(db)
	if err != nil {
		return nil, nil, err
	}
	device, deviceErr := currentDeviceContext()
	raw, err := json.Marshal(envelope{StorageKey: storageKey, KeyringController: controller, DeviceContext: device})
	if err != nil {
		return nil, nil, err
	}
	parsed, err := parse(raw)
	if err != nil {
		return nil, nil, err
	}
	if _, err := parsed.devicePassword(); err != nil {
		if deviceErr != nil {
			return nil, nil, fmt.Errorf("%w: %w", err, deviceErr)
		}
		return nil, nil, err
	}
	return []jsontext.Value{raw}, nil, nil
}

// readController returns the first controller entry whose vaultV2 parses, or why the last one present did not.
func readController(db *leveldb.DB) (string, json.RawMessage, error) {
	var lastErr error
	for _, key := range controllerKeys {
		value, err := db.Get([]byte(key), nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", nil, fmt.Errorf("read %s: %w", key, err)
		}
		var controller keyringController
		if err := json.Unmarshal(value, &controller); err != nil {
			lastErr = fmt.Errorf("parse %s: %w", key, err)
			continue
		}
		if _, err := controller.vaultV2(); err != nil {
			lastErr = fmt.Errorf("%s: %w", key, err)
			continue
		}
		return key, value, nil
	}
	if lastErr != nil {
		return "", nil, lastErr
	}
	return "", nil, fmt.Errorf("%w: no KeyringController or backupKeyring entry", vault.ErrNotFound)
}

// Parse decodes a raw OKX Wallet vault without a password.
func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}
