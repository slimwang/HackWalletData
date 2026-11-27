package mnemonic

import (
	"errors"
	"slices"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

var ErrNotFound = errors.New("decrypted vault holds no checksum-valid mnemonic")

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
