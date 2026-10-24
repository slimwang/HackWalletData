package okx

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	Name        = "okx"
	ExtensionID = "mcohilncbfahbmgdjkbpemcciiolgcge"
	Format      = "okx-keyring-controller-v2"
)

type DeviceContext struct {
	PlatformOS  string `json:"platform_os"`
	ExtensionID string `json:"extension_id"`
	CPUModel    string `json:"cpu_model,omitempty"`
}

type rawVaultEnvelope struct {
	StorageKey        string          `json:"storage_key"`
	KeyringController json.RawMessage `json:"keyring_controller"`
	DeviceContext     DeviceContext   `json:"device_context"`
}

type keyringController struct {
	EnableRandom *bool           `json:"enableRandom,omitempty"`
	VaultV2      json.RawMessage `json:"vaultV2"`
}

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
	Hash                 string               `json:"hash"`
	Iterations           int                  `json:"iterations"`
	RandomPasswordParams randomPasswordParams `json:"randomPasswordParams"`
}

type randomPasswordParams struct {
	Version        int    `json:"version"`
	SuccessfulList []bool `json:"successfulList"`
}

type ParsedVault struct {
	Data                  []byte
	IV                    []byte
	Salt                  []byte
	Algorithm             string
	Hash                  string
	Iterations            int
	EnableRandom          bool
	RandomPasswordVersion int
	SuccessfulList        []bool
	DeviceContext         DeviceContext
}

type Inspection struct {
	KDF                 string   `json:"kdf"`
	Iterations          int      `json:"iterations"`
	Cipher              string   `json:"cipher"`
	IVBytes             int      `json:"iv_bytes"`
	DataBytes           int      `json:"data_bytes"`
	DeviceBound         bool     `json:"device_bound"`
	DeviceFactorVersion int      `json:"device_factor_version,omitempty"`
	DeviceFactors       []string `json:"device_factors,omitempty"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX Vault envelope: %w", err)
	}
	if len(envelope.KeyringController) == 0 {
		return ParsedVault{}, errors.New("OKX Vault envelope is missing keyring_controller")
	}
	var controller keyringController
	if err := json.Unmarshal(envelope.KeyringController, &controller); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX KeyringController: %w", err)
	}
	vaultRaw, err := decodeVaultV2(controller.VaultV2)
	if err != nil {
		return ParsedVault{}, err
	}
	var vault vaultJSON
	if err := json.Unmarshal(vaultRaw, &vault); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX vaultV2 JSON: %w", err)
	}
	if vault.Data == "" || vault.IV == "" || vault.Salt == "" {
		return ParsedVault{}, errors.New("OKX vaultV2 is missing data, iv, or salt")
	}
	if !strings.EqualFold(vault.KeyMetadata.Algorithm, "PBKDF2") {
		return ParsedVault{}, fmt.Errorf("unsupported OKX KDF algorithm %q", vault.KeyMetadata.Algorithm)
	}
	hashName := strings.ToUpper(vault.KeyMetadata.Params.Hash)
	if hashName != "SHA-256" && hashName != "SHA-512" {
		return ParsedVault{}, fmt.Errorf("unsupported OKX PBKDF2 hash %q", vault.KeyMetadata.Params.Hash)
	}
	if vault.KeyMetadata.Params.Iterations <= 0 {
		return ParsedVault{}, errors.New("invalid OKX PBKDF2 iteration count")
	}
	data, err := decodeBase64(vault.Data)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX data encoding: %w", err)
	}
	iv, err := decodeBase64(vault.IV)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX iv encoding: %w", err)
	}
	salt, err := decodeBase64(vault.Salt)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid OKX salt encoding: %w", err)
	}
	enableRandom := controller.EnableRandom != nil && *controller.EnableRandom
	return ParsedVault{
		Data: data, IV: iv, Salt: salt,
		Algorithm: vault.KeyMetadata.Algorithm, Hash: hashName,
		Iterations:            vault.KeyMetadata.Params.Iterations,
		EnableRandom:          enableRandom,
		RandomPasswordVersion: vault.KeyMetadata.Params.RandomPasswordParams.Version,
		SuccessfulList:        append([]bool(nil), vault.KeyMetadata.Params.RandomPasswordParams.SuccessfulList...),
		DeviceContext:         envelope.DeviceContext,
	}, nil
}

func Inspect(parsed ParsedVault) Inspection {
	inspection := Inspection{
		KDF: "pbkdf2-" + strings.ReplaceAll(strings.ToLower(parsed.Hash), "-", ""), Iterations: parsed.Iterations,
		Cipher: "aes-256-gcm", IVBytes: len(parsed.IV), DataBytes: len(parsed.Data),
		DeviceBound: parsed.EnableRandom,
	}
	if parsed.EnableRandom {
		inspection.DeviceFactorVersion = parsed.RandomPasswordVersion
		factorNames := deviceFactorNames(parsed.RandomPasswordVersion)
		for i, successful := range parsed.SuccessfulList {
			if successful && i < len(factorNames) {
				inspection.DeviceFactors = append(inspection.DeviceFactors, factorNames[i])
			}
		}
	}
	return inspection
}

func decodeVaultV2(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errors.New("OKX KeyringController is missing vaultV2")
	}
	if raw[0] != '"' {
		return append([]byte(nil), raw...), nil
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil || encoded == "" {
		return nil, errors.New("invalid OKX vaultV2 string")
	}
	return []byte(encoded), nil
}

func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

func deviceFactorNames(version int) []string {
	switch version {
	case 0:
		return []string{"legacy_empty_value"}
	case 1:
		return []string{"platform_os", "extension_id", "cpu_model"}
	default:
		return nil
	}
}
