package okx

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/wallet/keyring"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
	"github.com/slimwang/hackwalletdata/internal/wallet/storedjson"
)

// deviceContext is the machine facts OKX can fold into a vault's password, as captured when archiving.
type deviceContext struct {
	PlatformOS  string `json:"platform_os"`
	ExtensionID string `json:"extension_id"`
	CPUModel    string `json:"cpu_model,omitempty"`
}

// envelope is the raw vault this build records: the controller exactly as stored, and the device facts it needs.
type envelope struct {
	StorageKey        string          `json:"storage_key"`
	KeyringController json.RawMessage `json:"keyring_controller"`
	DeviceContext     deviceContext   `json:"device_context"`
}

type keyringController struct {
	EnableRandom bool            `json:"enableRandom"`
	VaultV2      json.RawMessage `json:"vaultV2"`
}

func (c keyringController) vaultV2() ([]byte, error) {
	if len(c.VaultV2) == 0 || string(c.VaultV2) == "null" {
		return nil, errors.New("KeyringController is missing vaultV2")
	}
	return storedjson.Unquote(c.VaultV2)
}

type parsedVault struct {
	cipher      passworder.Vault
	deviceBound bool
	factors     deviceFactors
	device      deviceContext
}

type inspection struct {
	KDF                 string   `json:"kdf"`
	Iterations          int      `json:"iterations"`
	Cipher              string   `json:"cipher"`
	IVBytes             int      `json:"iv_bytes"`
	DataBytes           int      `json:"data_bytes"`
	DeviceBound         bool     `json:"device_bound"`
	DeviceFactorVersion int      `json:"device_factor_version,omitzero"`
	DeviceFactors       []string `json:"device_factors,omitempty"`
}

func parse(raw []byte) (parsedVault, error) {
	var stored envelope
	if err := json.Unmarshal(raw, &stored); err != nil {
		return parsedVault{}, fmt.Errorf("parse vault envelope: %w", err)
	}
	if len(stored.KeyringController) == 0 {
		return parsedVault{}, errors.New("vault envelope is missing keyring_controller")
	}
	var controller keyringController
	if err := json.Unmarshal(stored.KeyringController, &controller); err != nil {
		return parsedVault{}, fmt.Errorf("parse KeyringController: %w", err)
	}
	vaultV2, err := controller.vaultV2()
	if err != nil {
		return parsedVault{}, err
	}
	cipher, err := passworder.Parse(vaultV2)
	if err != nil {
		return parsedVault{}, fmt.Errorf("vaultV2: %w", err)
	}
	if !strings.EqualFold(cipher.Algorithm, "PBKDF2") {
		return parsedVault{}, fmt.Errorf("unsupported KDF algorithm %q", cipher.Algorithm)
	}
	if cipher.Hash != "SHA-256" && cipher.Hash != "SHA-512" {
		return parsedVault{}, fmt.Errorf("unsupported PBKDF2 hash %q", cipher.Hash)
	}
	if cipher.Iterations <= 0 {
		return parsedVault{}, fmt.Errorf("invalid PBKDF2 iteration count %d", cipher.Iterations)
	}
	var metadata struct {
		KeyMetadata struct {
			Params struct {
				RandomPasswordParams deviceFactors `json:"randomPasswordParams"`
			} `json:"params"`
		} `json:"keyMetadata"`
	}
	if err := json.Unmarshal(vaultV2, &metadata); err != nil {
		return parsedVault{}, fmt.Errorf("parse vaultV2 device factors: %w", err)
	}
	return parsedVault{
		cipher:      cipher,
		deviceBound: controller.EnableRandom,
		factors:     metadata.KeyMetadata.Params.RandomPasswordParams,
		device:      stored.DeviceContext,
	}, nil
}

// devicePassword is "" for a vault that is not bound to its device.
func (v parsedVault) devicePassword() (string, error) {
	if !v.deviceBound {
		return "", nil
	}
	return devicePassword(v.factors, v.device)
}

func (v parsedVault) Inspect() any {
	details := inspection{
		KDF:         "pbkdf2-" + strings.ReplaceAll(strings.ToLower(v.cipher.Hash), "-", ""),
		Iterations:  v.cipher.Iterations,
		Cipher:      "aes-256-gcm",
		IVBytes:     len(v.cipher.IV),
		DataBytes:   len(v.cipher.Data),
		DeviceBound: v.deviceBound,
	}
	if v.deviceBound {
		details.DeviceFactorVersion = v.factors.Version
		names := deviceFactorNames(v.factors.Version)
		for i, used := range v.factors.Successful {
			if used && i < len(names) {
				details.DeviceFactors = append(details.DeviceFactors, names[i])
			}
		}
	}
	return details
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	suffix, err := v.devicePassword()
	if err != nil {
		return nil, err
	}
	plaintext, err := v.cipher.Open(password + suffix)
	if err != nil {
		return nil, err
	}
	phrases, err := keyring.Mnemonics(plaintext, "")
	if err != nil {
		return nil, err
	}
	return mnemonic.Valid(phrases)
}
