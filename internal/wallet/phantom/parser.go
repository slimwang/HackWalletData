package phantom

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	Name                 = "phantom"
	ExtensionID          = "bfnaelmomeimhlpmgjnjophhpkkoljpa"
	Format               = "phantom-encrypted-storage-v1"
	EncryptionKeyName    = ".phantom-labs.encryption.encryptionKey"
	SeedStorageKeyPrefix = ".phantom-labs.vault.seed."
	// Phantom records kdf, iterations, digest, salt and nonce, but not the
	// scrypt cost parameters, so these are read from the distributed extension
	// rather than observed. A change on Phantom's side looks like a wrong
	// password, so Inspect must not present them as facts.
	assumedSource = "assumed-from-extension-code"

	scryptN         = 1 << 12
	scryptR         = 8
	scryptP         = 1
	derivedKeyBytes = 32
)

type rawVaultEnvelope struct {
	EncryptionKeyStorageKey string          `json:"encryption_key_storage_key"`
	EncryptionKey           json.RawMessage `json:"encryption_key"`
	SeedStorageKey          string          `json:"seed_storage_key"`
	Seed                    json.RawMessage `json:"seed"`
}

type encryptedText struct {
	Encrypted  string `json:"encrypted"`
	Nonce      string `json:"nonce"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Digest     string `json:"digest"`
}

type encryptionKeyRecord struct {
	Version      int           `json:"version"`
	EncryptedKey encryptedText `json:"encryptedKey"`
}

type seedRecord struct {
	Version int           `json:"version"`
	Content encryptedText `json:"content"`
}

type ParsedVault struct {
	SeedIdentifier string
	EncryptionKey  encryptedText
	Seed           encryptedText
}

type EncryptionInspection struct {
	KDF                string `json:"kdf"`
	ScryptParamsSource string `json:"scrypt_params_source"`
	ScryptN            int    `json:"scrypt_n"`
	ScryptR            int    `json:"scrypt_r"`
	ScryptP            int    `json:"scrypt_p"`
	DerivedKeyBytes    int    `json:"derived_key_bytes"`
	Cipher             string `json:"cipher"`
	NonceBytes         int    `json:"nonce_bytes"`
	EncryptedBytes     int    `json:"encrypted_bytes"`
	MetadataIterations int    `json:"metadata_iterations"`
	MetadataDigest     string `json:"metadata_digest"`
}

type Inspection struct {
	SeedIdentifier string               `json:"seed_identifier"`
	Layers         int                  `json:"encryption_layers"`
	MasterKey      EncryptionInspection `json:"master_key"`
	Seed           EncryptionInspection `json:"seed"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Phantom Vault envelope: %w", err)
	}
	if envelope.EncryptionKeyStorageKey != EncryptionKeyName {
		return ParsedVault{}, fmt.Errorf("unexpected Phantom encryption-key storage key %q", envelope.EncryptionKeyStorageKey)
	}
	if !strings.HasPrefix(envelope.SeedStorageKey, SeedStorageKeyPrefix) {
		return ParsedVault{}, fmt.Errorf("unexpected Phantom seed storage key %q", envelope.SeedStorageKey)
	}
	seedIdentifier := strings.TrimPrefix(envelope.SeedStorageKey, SeedStorageKeyPrefix)
	if seedIdentifier == "" {
		return ParsedVault{}, errors.New("Phantom seed storage key has no identifier")
	}
	var keyRecord encryptionKeyRecord
	if err := json.Unmarshal(envelope.EncryptionKey, &keyRecord); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Phantom encryption-key record: %w", err)
	}
	if keyRecord.Version != 1 {
		return ParsedVault{}, fmt.Errorf("unsupported Phantom encryption-key version %d", keyRecord.Version)
	}
	var seed seedRecord
	if err := json.Unmarshal(envelope.Seed, &seed); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Phantom seed record: %w", err)
	}
	if seed.Version != 1 {
		return ParsedVault{}, fmt.Errorf("unsupported Phantom seed-record version %d", seed.Version)
	}
	if err := validateEncryptedText("master key", keyRecord.EncryptedKey); err != nil {
		return ParsedVault{}, err
	}
	if err := validateEncryptedText("seed", seed.Content); err != nil {
		return ParsedVault{}, err
	}
	return ParsedVault{SeedIdentifier: seedIdentifier, EncryptionKey: keyRecord.EncryptedKey, Seed: seed.Content}, nil
}

func Inspect(parsed ParsedVault) Inspection {
	return Inspection{
		SeedIdentifier: parsed.SeedIdentifier,
		Layers:         2,
		MasterKey:      inspectEncryptedText(parsed.EncryptionKey),
		Seed:           inspectEncryptedText(parsed.Seed),
	}
}

func validateEncryptedText(label string, value encryptedText) error {
	if value.KDF != "scrypt" {
		return fmt.Errorf("unsupported Phantom %s KDF %q", label, value.KDF)
	}
	if value.Encrypted == "" || value.Nonce == "" || value.Salt == "" {
		return fmt.Errorf("Phantom %s is missing encrypted, nonce, or salt", label)
	}
	nonce, err := decodeBase58(value.Nonce)
	if err != nil {
		return fmt.Errorf("invalid Phantom %s nonce: %w", label, err)
	}
	if len(nonce) != 24 {
		return fmt.Errorf("invalid Phantom %s nonce length %d", label, len(nonce))
	}
	salt, err := decodeBase58(value.Salt)
	if err != nil {
		return fmt.Errorf("invalid Phantom %s salt: %w", label, err)
	}
	if len(salt) != 16 {
		return fmt.Errorf("invalid Phantom %s salt length %d", label, len(salt))
	}
	ciphertext, err := decodeBase58(value.Encrypted)
	if err != nil {
		return fmt.Errorf("invalid Phantom %s ciphertext: %w", label, err)
	}
	if len(ciphertext) < 17 {
		return fmt.Errorf("invalid Phantom %s ciphertext length %d", label, len(ciphertext))
	}
	return nil
}

func inspectEncryptedText(value encryptedText) EncryptionInspection {
	nonce, _ := decodeBase58(value.Nonce)
	ciphertext, _ := decodeBase58(value.Encrypted)
	return EncryptionInspection{
		KDF: value.KDF, ScryptParamsSource: assumedSource,
		ScryptN: scryptN, ScryptR: scryptR, ScryptP: scryptP, DerivedKeyBytes: derivedKeyBytes,
		Cipher: "xsalsa20-poly1305", NonceBytes: len(nonce), EncryptedBytes: len(ciphertext),
		MetadataIterations: value.Iterations, MetadataDigest: value.Digest,
	}
}
