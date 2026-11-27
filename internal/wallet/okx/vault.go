package okx

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/keyring"
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/passworder"
	"github.com/slimwang/hackwalletdata/internal/storedjson"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

type deviceContext struct {
	PlatformOS  string `json:"platform_os"`
	ExtensionID string `json:"extension_id"`
	CPUModel    string `json:"cpu_model,omitempty"`
}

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

type deviceBinding struct {
	DeviceBound   bool     `json:"device_bound"`
	FactorVersion int      `json:"device_factor_version,omitzero"`
	Factors       []string `json:"device_factors,omitempty"`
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

func (v parsedVault) devicePassword() (string, error) {
	if !v.deviceBound {
		return "", nil
	}
	return devicePassword(v.factors, v.device)
}

func (v parsedVault) Describe() vault.Description {
	binding := deviceBinding{DeviceBound: v.deviceBound}
	if v.deviceBound {
		binding.FactorVersion = v.factors.Version
		names := deviceFactorNames(v.factors.Version)
		for i, used := range v.factors.Successful {
			if used && i < len(names) {
				binding.Factors = append(binding.Factors, names[i])
			}
		}
	}
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers:         []vault.Layer{v.cipher.Layer("vault", vault.ParamsRecorded)},
		Details:        binding,
	}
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
