package metamask

import (
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
)

type parsedVault struct {
	cipher passworder.Vault
}

type inspection struct {
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Cipher     string `json:"cipher"`
	IVBytes    int    `json:"iv_bytes"`
	DataBytes  int    `json:"data_bytes"`
}

func parse(raw []byte) (parsedVault, error) {
	cipher, err := passworder.Parse(raw)
	if err != nil {
		return parsedVault{}, err
	}
	if cipher.Iterations <= 0 {
		cipher.Iterations = legacyIterations
	}
	return parsedVault{cipher: cipher}, nil
}

func (v parsedVault) Inspect() any {
	return inspection{
		KDF:        "pbkdf2-sha256",
		Iterations: v.cipher.Iterations,
		Cipher:     "aes-256-gcm",
		IVBytes:    len(v.cipher.IV),
		DataBytes:  len(v.cipher.Data),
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
