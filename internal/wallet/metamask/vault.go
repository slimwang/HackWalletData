package metamask

import (
	"fmt"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/keyring"
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/passworder"
	"github.com/slimwang/hackwalletdata/internal/vault"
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
	if cipher.Algorithm != "" && !strings.EqualFold(cipher.Algorithm, "PBKDF2") {
		return parsedVault{}, fmt.Errorf("unsupported KDF algorithm %q", cipher.Algorithm)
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
