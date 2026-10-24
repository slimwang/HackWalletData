package binance

import (
	"encoding/json"
	"errors"

	"github.com/slimwang/HackWalletData/internal/types"
)

// Wallet exposes Binance Wallet through the shared wallet interface.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() types.StorageKind { return types.LocalExtensionSettings }

func (Wallet) Extract(levelDBDir, browser, profile string) ([]types.VaultRecord, []types.Warning, error) {
	return Extract(levelDBDir, browser, profile)
}

func (Wallet) Inspect(raw json.RawMessage) (any, error) {
	parsed, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return Inspect(parsed), nil
}

func (Wallet) Recover(raw json.RawMessage, password string) ([]string, error) {
	parsed, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	decrypted, err := Decrypt(parsed, password)
	if err != nil {
		if errors.Is(err, ErrPasswordMismatch) {
			return nil, types.ErrCandidateRejected
		}
		return nil, err
	}
	return Recover(decrypted)
}
