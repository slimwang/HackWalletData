package binance

import (
	"fmt"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
)

type parsedVault struct {
	cipher passworder.Vault
}

func parse(raw []byte) (parsedVault, error) {
	cipher, err := passworder.Parse(raw)
	if err != nil {
		return parsedVault{}, err
	}
	if !strings.EqualFold(cipher.Algorithm, "PBKDF2") {
		return parsedVault{}, fmt.Errorf("unsupported KDF algorithm %q", cipher.Algorithm)
	}
	if cipher.Iterations <= 0 {
		return parsedVault{}, fmt.Errorf("invalid PBKDF2 iteration count %d", cipher.Iterations)
	}
	return parsedVault{cipher: cipher}, nil
}

func (v parsedVault) Describe() vault.Description {
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers:         []vault.Layer{v.cipher.Layer("vault", vault.ParamsRecorded)},
	}
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	plaintext, err := v.cipher.Open(password)
	if err != nil {
		return nil, err
	}
	phrases, err := keyring.Mnemonics(plaintext, hdKeyring)
	if err != nil {
		return nil, err
	}
	return mnemonic.Valid(phrases)
}
