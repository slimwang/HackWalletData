package binance

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	Name        = "binance"
	ExtensionID = "cadiboklkpojfamcoggejbbdjcoiljjk"
	Format      = "binance-keyring-vault-v1"
	StorageKey  = "keyring-vault"
)

type vaultJSON struct {
	Data        string      `json:"data"`
	IV          string      `json:"iv"`
	Salt        string      `json:"salt"`
	KeyMetadata keyMetadata `json:"keyMetadata"`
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
	Algorithm  string
	Iterations int
}

type Inspection struct {
	KDF                string `json:"kdf"`
	Iterations         int    `json:"iterations"`
	Cipher             string `json:"cipher"`
	SaltBytes          int    `json:"salt_bytes"`
	IVBytes            int    `json:"iv_bytes"`
	DataBytes          int    `json:"data_bytes"`
	AuthenticatorBytes int    `json:"authenticator_bytes"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var vault vaultJSON
	if err := json.Unmarshal(raw, &vault); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Binance Vault JSON: %w", err)
	}
	if vault.Data == "" || vault.IV == "" || vault.Salt == "" {
		return ParsedVault{}, errors.New("Binance Vault is missing data, iv, or salt")
	}
	if !strings.EqualFold(vault.KeyMetadata.Algorithm, "PBKDF2") {
		return ParsedVault{}, fmt.Errorf("unsupported Binance KDF algorithm %q", vault.KeyMetadata.Algorithm)
	}
	if vault.KeyMetadata.Params.Iterations <= 0 {
		return ParsedVault{}, errors.New("invalid Binance PBKDF2 iteration count")
	}
	data, err := decodeBase64(vault.Data)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Binance data encoding: %w", err)
	}
	if len(data) < 17 {
		return ParsedVault{}, fmt.Errorf("invalid Binance ciphertext length %d", len(data))
	}
	iv, err := decodeBase64(vault.IV)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Binance iv encoding: %w", err)
	}
	if len(iv) == 0 {
		return ParsedVault{}, errors.New("invalid Binance iv length 0")
	}
	salt, err := decodeBase64(vault.Salt)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Binance salt encoding: %w", err)
	}
	if len(salt) == 0 {
		return ParsedVault{}, errors.New("invalid Binance salt length 0")
	}
	return ParsedVault{
		Data: data, IV: iv, Salt: salt, Algorithm: vault.KeyMetadata.Algorithm,
		Iterations: vault.KeyMetadata.Params.Iterations,
	}, nil
}

func Inspect(parsed ParsedVault) Inspection {
	return Inspection{
		KDF: "pbkdf2-sha256", Iterations: parsed.Iterations, Cipher: "aes-256-gcm",
		SaltBytes: len(parsed.Salt), IVBytes: len(parsed.IV), DataBytes: len(parsed.Data),
		AuthenticatorBytes: 16,
	}
}

func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}
