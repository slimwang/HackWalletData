// Package okx reads OKX Wallet's vault: a MetaMask-derived KeyringController vault that can be bound to the device.
package okx

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "okx"
	ExtensionID = "mcohilncbfahbmgdjkbpemcciiolgcge"
	Format      = "okx-keyring-controller-v2"
)

// controllerKeys hold the KeyringController: the live record first, then the backup OKX keeps beside it.
var controllerKeys = []string{"KeyringController", "backupKeyring"}

// Wallet is OKX Wallet in the wallet registry.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() vault.StorageKind { return vault.LocalExtensionSettings }
func (Wallet) Format() string             { return Format }

// Extract records this machine's device facts beside the controller, as a device-bound vault cannot be
// unlocked anywhere else without them.
func (Wallet) Extract(db *leveldb.DB) ([]json.RawMessage, []error, error) {
	storageKey, controller, err := readController(db)
	if err != nil {
		return nil, nil, err
	}
	device, deviceErr := currentDeviceContext()
	raw, err := json.Marshal(envelope{StorageKey: storageKey, KeyringController: controller, DeviceContext: device})
	if err != nil {
		return nil, nil, err
	}
	v, err := parse(raw)
	if err != nil {
		return nil, nil, err
	}
	if _, err := v.devicePassword(); err != nil {
		if deviceErr != nil {
			return nil, nil, fmt.Errorf("%w: %w", err, deviceErr)
		}
		return nil, nil, err
	}
	return []json.RawMessage{raw}, nil, nil
}

// readController returns the first controller record whose vaultV2 parses, or why the last one present did not.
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
	return "", nil, fmt.Errorf("%w: no KeyringController or backupKeyring record", vault.ErrNone)
}

func (Wallet) Parse(raw json.RawMessage) (vault.Encrypted, error) {
	return parse(raw)
}
