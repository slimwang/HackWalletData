// Package keyring reads the keyrings a decrypted MetaMask KeyringController vault holds, a format Binance Wallet
// and OKX Wallet reuse.
package keyring

import (
	"encoding/json"
	"fmt"
)

// Mnemonics returns the mnemonic of each decrypted keyring of keyringType, or of every keyring when it is "".
// eth-hd-keyring serializes the mnemonic either as text or as an array of its bytes; a keyring whose data is not an
// object, such as an imported account's list of keys, holds none.
func Mnemonics(plaintext []byte, keyringType string) ([]string, error) {
	var keyrings []struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(plaintext, &keyrings); err != nil {
		return nil, fmt.Errorf("parse decrypted keyrings: %w", err)
	}
	var mnemonics []string
	for _, entry := range keyrings {
		if keyringType != "" && entry.Type != keyringType {
			continue
		}
		var data struct {
			Mnemonic json.RawMessage `json:"mnemonic"`
		}
		if json.Unmarshal(entry.Data, &data) != nil {
			continue
		}
		if phrase, ok := decodeMnemonic(data.Mnemonic); ok {
			mnemonics = append(mnemonics, phrase)
		}
	}
	return mnemonics, nil
}

func decodeMnemonic(raw json.RawMessage) (string, bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, true
	}
	var data []byte // a JSON array decodes element by element, rejecting any value outside 0–255
	if json.Unmarshal(raw, &data) == nil {
		return string(data), true
	}
	return "", false
}
