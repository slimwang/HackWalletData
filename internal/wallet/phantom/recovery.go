package phantom

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/tyler-smith/go-bip39"
)

type seedPlaintext struct {
	Version    int             `json:"version"`
	Identifier string          `json:"identifier"`
	Entropy    json.RawMessage `json:"entropy"`
}

func Recover(seed DecryptedSeed) ([]string, error) {
	var plaintext seedPlaintext
	if err := json.Unmarshal(seed.Plaintext, &plaintext); err != nil {
		return nil, fmt.Errorf("invalid decrypted Phantom seed JSON: %w", err)
	}
	if plaintext.Version != 1 {
		return nil, fmt.Errorf("unsupported decrypted Phantom seed version %d", plaintext.Version)
	}
	if plaintext.Identifier == "" || seed.SeedIdentifier == "" || plaintext.Identifier != seed.SeedIdentifier {
		return nil, errors.New("decrypted Phantom seed identifier does not match its storage key")
	}
	entropy, err := decodeEntropy(plaintext.Entropy)
	if err != nil {
		return nil, err
	}
	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return nil, fmt.Errorf("convert Phantom entropy to BIP-39 mnemonic: %w", err)
	}
	if !bip39.IsMnemonicValid(mnemonic) {
		return nil, errors.New("recovered Phantom mnemonic failed BIP-39 checksum validation")
	}
	return []string{mnemonic}, nil
}

func decodeEntropy(raw json.RawMessage) ([]byte, error) {
	var object map[string]int
	if err := json.Unmarshal(raw, &object); err == nil && len(object) > 0 {
		entropy := make([]byte, len(object))
		for i := range entropy {
			value, ok := object[strconv.Itoa(i)]
			if !ok || value < 0 || value > 255 {
				return nil, fmt.Errorf("Phantom entropy object is missing a valid byte at index %d", i)
			}
			entropy[i] = byte(value)
		}
		if !validEntropyLength(len(entropy)) {
			return nil, fmt.Errorf("invalid Phantom entropy length %d", len(entropy))
		}
		return entropy, nil
	}
	var values []int
	if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 {
		return nil, errors.New("Phantom seed has no supported entropy representation")
	}
	if !validEntropyLength(len(values)) {
		return nil, fmt.Errorf("invalid Phantom entropy length %d", len(values))
	}
	entropy := make([]byte, len(values))
	for i, value := range values {
		if value < 0 || value > 255 {
			return nil, fmt.Errorf("invalid Phantom entropy byte at index %d", i)
		}
		entropy[i] = byte(value)
	}
	return entropy, nil
}

func validEntropyLength(length int) bool {
	return length == 16 || length == 20 || length == 24 || length == 28 || length == 32
}
