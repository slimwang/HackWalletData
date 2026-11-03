// Package metamask reads MetaMask's KeyringController vault.
package metamask

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
)

const (
	Name        = "metamask"
	ExtensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	Format      = "metamask-keyring-controller-vault-v1"

	// legacyIterations is the PBKDF2 count of vaults written before MetaMask recorded key metadata.
	legacyIterations = 10000
)

// storageKeys hold the KeyringController state: its own record, then the aggregated state newer versions write.
var storageKeys = []string{"KeyringController", "data"}

// Wallet is MetaMask in the wallet registry.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() vault.StorageKind { return vault.LocalExtensionSettings }
func (Wallet) Format() string             { return Format }

// Extract reports a record it cannot read only when no other one holds a vault, since newer versions keep
// the controller in both.
func (Wallet) Extract(db *leveldb.DB) ([]json.RawMessage, []error, error) {
	var (
		vaults     []json.RawMessage
		unreadable error
	)
	for _, key := range storageKeys {
		value, err := db.Get([]byte(key), nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", key, err)
		}
		raw, err := vaultIn(key, value)
		if err != nil {
			unreadable = fmt.Errorf("%s: %w", key, err)
			continue
		}
		if raw == nil {
			continue
		}
		if _, err := parse(raw); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", key, err)
		}
		vaults = append(vaults, raw)
	}
	switch {
	case len(vaults) > 0:
		return vaults, nil, nil
	case unreadable != nil:
		return nil, nil, unreadable
	default:
		return nil, nil, fmt.Errorf("%w: no KeyringController Vault record", vault.ErrNone)
	}
}

// vaultIn returns the vault a storage value holds, or nil when it holds none yet.
func vaultIn(key string, value []byte) (json.RawMessage, error) {
	controller := value
	if key == "data" {
		var state struct {
			KeyringController json.RawMessage `json:"KeyringController"`
		}
		if err := json.Unmarshal(value, &state); err != nil {
			return nil, fmt.Errorf("parse extension state: %w", err)
		}
		if len(state.KeyringController) == 0 {
			return nil, nil
		}
		controller = state.KeyringController
	}
	var record struct {
		Vault json.RawMessage `json:"vault"`
	}
	if err := json.Unmarshal(controller, &record); err != nil {
		return nil, fmt.Errorf("parse KeyringController: %w", err)
	}
	if len(record.Vault) == 0 || string(record.Vault) == "null" {
		return nil, nil
	}
	return keyring.Unquote(record.Vault)
}

func (Wallet) Parse(raw json.RawMessage) (vault.Encrypted, error) {
	return parse(raw)
}
