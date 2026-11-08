// Package mnemonic checks the BIP-39 recovery phrases a decrypted wallet yields.
package mnemonic

import (
	"errors"
	"slices"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

// ErrNotFound reports decrypted wallet data that holds no checksum-valid phrase.
var ErrNotFound = errors.New("decrypted vault holds no checksum-valid mnemonic")

// Valid keeps each candidate that is a checksum-valid BIP-39 phrase, whitespace-normalized, once and in order.
func Valid(candidates []string) ([]string, error) {
	var phrases []string
	for _, candidate := range candidates {
		phrase := strings.Join(strings.Fields(candidate), " ")
		if phrase == "" || !bip39.IsMnemonicValid(phrase) || slices.Contains(phrases, phrase) {
			continue
		}
		phrases = append(phrases, phrase)
	}
	if len(phrases) == 0 {
		return nil, ErrNotFound
	}
	return phrases, nil
}
