package metamask

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Name        = "metamask"
	ExtensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	Format      = "metamask-keyring-controller-vault-v1"
)

type vaultJSON struct {
	Data        string       `json:"data"`
	IV          string       `json:"iv"`
	Salt        string       `json:"salt"`
	KeyMetadata *keyMetadata `json:"keyMetadata,omitempty"`
}

type keyMetadata struct {
	Algorithm string    `json:"algorithm"`
	Params    keyParams `json:"params"`
}

type keyParams struct {
	Iterations int `json:"iterations"`
}

type ParsedVault struct {
	Data       []byte
	IV         []byte
	Salt       []byte
	Iterations int
}

type Inspection struct {
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Cipher     string `json:"cipher"`
	IVBytes    int    `json:"iv_bytes"`
	DataBytes  int    `json:"data_bytes"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var vault vaultJSON
	if err := json.Unmarshal(raw, &vault); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid MetaMask Vault JSON: %w", err)
	}
	if vault.Data == "" || vault.IV == "" || vault.Salt == "" {
		return ParsedVault{}, errors.New("MetaMask Vault is missing data, iv, or salt")
	}
	data, err := base64.StdEncoding.DecodeString(vault.Data)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid MetaMask data encoding: %w", err)
	}
	iv, err := base64.StdEncoding.DecodeString(vault.IV)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid MetaMask iv encoding: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(vault.Salt)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid MetaMask salt encoding: %w", err)
	}
	iterations := 10000
	if vault.KeyMetadata != nil && vault.KeyMetadata.Params.Iterations > 0 {
		iterations = vault.KeyMetadata.Params.Iterations
	}
	return ParsedVault{Data: data, IV: iv, Salt: salt, Iterations: iterations}, nil
}

func Inspect(parsed ParsedVault) Inspection {
	return Inspection{
		KDF:        "pbkdf2-sha256",
		Iterations: parsed.Iterations,
		Cipher:     "aes-256-gcm",
		IVBytes:    len(parsed.IV),
		DataBytes:  len(parsed.Data),
	}
}
