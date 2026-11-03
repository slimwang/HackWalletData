package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
)

// ErrNone reports extension storage that holds no record the wallet keeps a vault in, as before onboarding.
var ErrNone = errors.New("no vault in extension storage")

// Encrypted is a parsed but still-sealed vault: described without a password, unlocked with one. Unlock must be
// safe to call concurrently, as recovery tries several candidates at once.
type Encrypted interface {
	// Inspect describes how the vault is encrypted, from the record alone.
	Inspect() any

	// Unlock returns the vault's checksum-valid mnemonics, or ErrCandidateRejected when password is wrong.
	Unlock(password string) ([]string, error)
}

type AuthenticationMethod string

const (
	AuthenticationPassword         AuthenticationMethod = "password"
	AuthenticationWebAuthnPlatform AuthenticationMethod = "webauthn-platform"
)

// UnsupportedAuthenticationError means the vault was collected and parsed,
// but recovery requires an authentication provider that this build cannot use.
// Wallet implementations identify their own storage format and return this
// common error so the application can handle the outcome consistently.
type UnsupportedAuthenticationError struct {
	Method AuthenticationMethod
}

func (err *UnsupportedAuthenticationError) Error() string {
	return fmt.Sprintf("authentication method %q is not supported", err.Method)
}

// Record is one encrypted wallet vault as the bundle keeps it. ID hashes the other identity fields with
// the RFC 8785 canonical form of the raw vault, so it is a stable reference and the record's integrity check
// at once, and no re-encoding of the same JSON (whitespace, escaping, member order) can break it.
type Record struct {
	ID       string         `json:"id"`
	Wallet   string         `json:"wallet"`
	Browser  string         `json:"browser"`
	Profile  string         `json:"profile"`
	Format   string         `json:"format"`
	RawVault jsontext.Value `json:"raw_vault"`
}

// NewRecord keeps raw compact but otherwise as written; JSON with no canonical form, as with duplicate
// names or invalid UTF-8, is rejected.
func NewRecord(walletName, browser, profile, format string, raw []byte) (Record, error) {
	rawVault := jsontext.Value(bytes.Clone(raw))
	if err := rawVault.Compact(); err != nil {
		return Record{}, fmt.Errorf("invalid raw vault JSON: %w", err)
	}
	id, err := vaultID(walletName, browser, profile, rawVault)
	if err != nil {
		return Record{}, fmt.Errorf("invalid raw vault JSON: %w", err)
	}
	return Record{
		ID:       id,
		Wallet:   walletName,
		Browser:  browser,
		Profile:  profile,
		Format:   format,
		RawVault: rawVault,
	}, nil
}

func vaultID(walletName, browser, profile string, raw jsontext.Value) (string, error) {
	canonical := raw.Clone()
	if err := canonical.Canonicalize(); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.Join([][]byte{
		[]byte(walletName), []byte(browser), []byte(profile), canonical,
	}, []byte{0}))
	return "vault-" + hex.EncodeToString(sum[:8]), nil
}

func (record Record) Validate() error {
	if record.ID == "" || record.Wallet == "" || record.Format == "" {
		return errors.New("vault record is missing identity fields")
	}
	id, err := vaultID(record.Wallet, record.Browser, record.Profile, record.RawVault)
	if err != nil {
		return fmt.Errorf("vault %s contains invalid raw JSON: %w", record.ID, err)
	}
	if id != record.ID {
		return fmt.Errorf("vault %s does not match its contents", record.ID)
	}
	return nil
}
