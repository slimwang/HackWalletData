// Package metamask reads MetaMask's KeyringController vault.
package metamask

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/storedjson"
)

const (
	Name        = "metamask"
	ExtensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	Storage     = browser.LocalExtensionSettings
	Format      = "metamask-keyring-controller-vault-v1"

	// legacyIterations is the PBKDF2 count of vaults written before MetaMask recorded key metadata.
	legacyIterations = 10000
)

// storageKeys hold the KeyringController state: its own entry, then the aggregated state newer versions write.
var storageKeys = []string{"KeyringController", "data"}

// Extract reports an entry it cannot read only when no other one holds a vault, since newer versions keep
// the controller in both.
func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	var (
		vaults     []jsontext.Value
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
		raw, err := vaultFromValue(key, value)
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
		return nil, nil, fmt.Errorf("%w: no KeyringController entry holds a vault", vault.ErrNotFound)
	}
}

// vaultFromValue returns the vault a storage value holds, or nil when it holds none yet.
func vaultFromValue(key string, value []byte) (jsontext.Value, error) {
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
	var keyringController struct {
		Vault json.RawMessage `json:"vault"`
	}
	if err := json.Unmarshal(controller, &keyringController); err != nil {
		return nil, fmt.Errorf("parse KeyringController: %w", err)
	}
	if len(keyringController.Vault) == 0 || string(keyringController.Vault) == "null" {
		return nil, nil
	}
	return storedjson.Unquote(keyringController.Vault)
}

// Parse decodes a raw MetaMask vault without a password.
func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}
