package metamask

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

type keyringEntry struct {
	Type string `json:"type"`
	Data struct {
		Mnemonic json.RawMessage `json:"mnemonic"`
	} `json:"data"`
}

func Recover(state DecryptedState) ([]string, error) {
	var entries []keyringEntry
	if err := json.Unmarshal(state.Plaintext, &entries); err != nil {
		return nil, fmt.Errorf("invalid decrypted MetaMask keyring JSON: %w", err)
	}
	seen := make(map[string]struct{})
	var mnemonics []string
	for _, entry := range entries {
		if len(entry.Data.Mnemonic) == 0 {
			continue
		}
		mnemonic := decodeMnemonic(entry.Data.Mnemonic)
		mnemonic = strings.Join(strings.Fields(mnemonic), " ")
		if mnemonic == "" || !bip39.IsMnemonicValid(mnemonic) {
			continue
		}
		if _, ok := seen[mnemonic]; ok {
			continue
		}
		seen[mnemonic] = struct{}{}
		mnemonics = append(mnemonics, mnemonic)
	}
	if len(mnemonics) == 0 {
		return nil, errors.New("decrypted MetaMask keyring contains no checksum-valid mnemonic")
	}
	return mnemonics, nil
}

func decodeMnemonic(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var values []int
	if json.Unmarshal(raw, &values) != nil || len(values) == 0 {
		return ""
	}
	buffer := make([]byte, len(values))
	for i, value := range values {
		if value < 0 || value > 255 {
			return ""
		}
		buffer[i] = byte(value)
	}
	return string(buffer)
}
