package coinbase

import (
	"errors"
	"sort"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

func Recover(state DecryptedState) ([]string, error) {
	accountIDs := make([]string, 0, len(state.Secrets))
	for accountID := range state.Secrets {
		accountIDs = append(accountIDs, accountID)
	}
	sort.Strings(accountIDs)
	seen := make(map[string]struct{})
	var mnemonics []string
	for _, accountID := range accountIDs {
		mnemonic := strings.Join(strings.Fields(state.Secrets[accountID]), " ")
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
		return nil, errors.New("decrypted Coinbase secrets contain no checksum-valid mnemonic")
	}
	return mnemonics, nil
}
