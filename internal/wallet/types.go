package wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type AuthenticationMethod string

const (
	AuthenticationPassword         AuthenticationMethod = "password"
	AuthenticationWebAuthnPlatform AuthenticationMethod = "webauthn-platform"
)

// UnsupportedAuthenticationError means the Vault was collected and parsed,
// but recovery requires an authentication provider that this build cannot use.
// Wallet implementations identify their own storage format and return this
// common error so the application can handle the outcome consistently.
type UnsupportedAuthenticationError struct {
	Method AuthenticationMethod
}

func (err *UnsupportedAuthenticationError) Error() string {
	return fmt.Sprintf("authentication method %q is not supported", err.Method)
}

type VaultRecord struct {
	ID        string          `json:"id"`
	Wallet    string          `json:"wallet"`
	Browser   string          `json:"browser"`
	Profile   string          `json:"profile"`
	Format    string          `json:"format"`
	RawVault  json.RawMessage `json:"raw_vault"`
	RawSHA256 string          `json:"raw_sha256"`
	Warnings  []Warning       `json:"warnings,omitempty"`
}

func NewVaultRecord(walletName, browser, profile, format string, raw []byte) (VaultRecord, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return VaultRecord{}, fmt.Errorf("invalid raw vault JSON: %w", err)
	}

	rawVault := append(json.RawMessage(nil), compact.Bytes()...)
	rawHash := sha256.Sum256(rawVault)
	idHash := sha256.Sum256(bytes.Join([][]byte{
		[]byte(walletName), []byte(browser), []byte(profile), rawVault,
	}, []byte{0}))

	return VaultRecord{
		ID:        "vault-" + hex.EncodeToString(idHash[:8]),
		Wallet:    walletName,
		Browser:   browser,
		Profile:   profile,
		Format:    format,
		RawVault:  rawVault,
		RawSHA256: hex.EncodeToString(rawHash[:]),
	}, nil
}

func (record VaultRecord) Validate() error {
	if record.ID == "" || record.Wallet == "" || record.Format == "" {
		return errors.New("vault record is missing identity fields")
	}
	if !json.Valid(record.RawVault) {
		return fmt.Errorf("vault %s contains invalid raw JSON", record.ID)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, record.RawVault); err != nil {
		return fmt.Errorf("vault %s contains invalid raw JSON: %w", record.ID, err)
	}
	hash := sha256.Sum256(compact.Bytes())
	if record.RawSHA256 != hex.EncodeToString(hash[:]) {
		return fmt.Errorf("vault %s raw SHA-256 mismatch", record.ID)
	}
	return nil
}
