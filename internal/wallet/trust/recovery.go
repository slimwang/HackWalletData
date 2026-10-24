package trust

import (
	"errors"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

func Recover(state DecryptedState) ([]string, error) {
	seen := make(map[string]struct{})
	var mnemonics []string
	for _, key := range state.StoredKeys {
		mnemonic := strings.Join(strings.Fields(string(key.Plaintext)), " ")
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
		return nil, errors.New("decrypted Trust Wallet StoredKeys contain no checksum-valid mnemonic")
	}
	return mnemonics, nil
}
