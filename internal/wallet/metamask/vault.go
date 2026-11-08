package metamask

import (
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
)

type parsedVault struct {
	cipher passworder.Vault
	params vault.ParamSource // where cipher.Iterations came from
}

func parse(raw []byte) (parsedVault, error) {
	cipher, err := passworder.Parse(raw)
	if err != nil {
		return parsedVault{}, err
	}
	params := vault.ParamsRecorded
	if cipher.Iterations <= 0 {
		cipher.Iterations, params = legacyIterations, vault.ParamsDefault
	}
	return parsedVault{cipher: cipher, params: params}, nil
}

func (v parsedVault) Describe() vault.Description {
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers:         []vault.Layer{v.cipher.Layer("vault", v.params)},
	}
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	plaintext, err := v.cipher.Open(password)
	if err != nil {
		return nil, err
	}
	phrases, err := keyring.Mnemonics(plaintext, "")
	if err != nil {
		return nil, err
	}
	return mnemonic.Valid(phrases)
}
