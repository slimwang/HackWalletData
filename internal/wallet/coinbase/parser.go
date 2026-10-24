package coinbase

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	Name        = "coinbase"
	ExtensionID = "hnfanknocfeofbddgcijnmhnfnkdnaad"
	Format      = "coinbase-indexeddb-secrets-v1"
	// Coinbase does not record its iteration count, so this is read from the
	// distributed extension rather than observed. Inspect must not present it
	// as a fact, and a change on Coinbase's side surfaces as a wrong password.
	Iterations = 300000

	assumedSource = "assumed-from-extension-code"
)

var valuePropertyMarker = []byte{'"', 5, 'v', 'a', 'l', 'u', 'e', '"'}

type rawVaultEnvelope struct {
	RecordKeyBase64   string `json:"record_key_base64"`
	RecordValueBase64 string `json:"record_value_base64"`
}

type encryptedSecretJSON struct {
	Mnemonic   string `json:"mnemonic"`
	Secret     string `json:"secret,omitempty"`
	Salt       []int  `json:"salt"`
	PasswordIV []int  `json:"passwordIv"`
}

type EncryptedSecret struct {
	AccountID string
	Data      []byte
	Salt      []byte
	IV        []byte
}

type ParsedVault struct {
	Secrets []EncryptedSecret
}

type Inspection struct {
	KDF              string `json:"kdf"`
	Iterations       int    `json:"iterations"`
	IterationsSource string `json:"iterations_source"`
	Cipher           string `json:"cipher"`
	EncryptedSecrets int    `json:"encrypted_secrets"`
	MnemonicAccounts int    `json:"mnemonic_accounts"`
	SaltBytes        int    `json:"salt_bytes"`
	IVBytes          int    `json:"iv_bytes"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Coinbase Vault envelope: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(envelope.RecordKeyBase64)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Coinbase IndexedDB key encoding: %w", err)
	}
	if !isSecretsRecordKey(key) {
		return ParsedVault{}, errors.New("Coinbase IndexedDB record is not secrets-id")
	}
	value, err := base64.StdEncoding.DecodeString(envelope.RecordValueBase64)
	if err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Coinbase IndexedDB value encoding: %w", err)
	}
	secretsRaw, err := extractSecretsJSON(value)
	if err != nil {
		return ParsedVault{}, err
	}
	var encrypted map[string]encryptedSecretJSON
	if err := json.Unmarshal(secretsRaw, &encrypted); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Coinbase secrets JSON: %w", err)
	}
	if len(encrypted) == 0 {
		return ParsedVault{}, errors.New("Coinbase secrets record is empty")
	}
	accountIDs := make([]string, 0, len(encrypted))
	for accountID := range encrypted {
		accountIDs = append(accountIDs, accountID)
	}
	sort.Strings(accountIDs)
	parsed := ParsedVault{Secrets: make([]EncryptedSecret, 0, len(accountIDs))}
	for _, accountID := range accountIDs {
		secret := encrypted[accountID]
		encoded := secret.Mnemonic
		if encoded == "" {
			encoded = secret.Secret
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(data) < 16 {
			return ParsedVault{}, fmt.Errorf("invalid Coinbase encrypted secret for %q", accountID)
		}
		salt, err := byteArray(secret.Salt)
		if err != nil || len(salt) != 32 {
			return ParsedVault{}, fmt.Errorf("invalid Coinbase salt for %q", accountID)
		}
		iv, err := byteArray(secret.PasswordIV)
		if err != nil || len(iv) != 12 {
			return ParsedVault{}, fmt.Errorf("invalid Coinbase passwordIv for %q", accountID)
		}
		parsed.Secrets = append(parsed.Secrets, EncryptedSecret{
			AccountID: accountID, Data: data, Salt: salt, IV: iv,
		})
	}
	return parsed, nil
}

func Inspect(parsed ParsedVault) Inspection {
	inspection := Inspection{
		KDF: "pbkdf2-sha256", Iterations: Iterations, IterationsSource: assumedSource,
		Cipher: "aes-256-gcm", EncryptedSecrets: len(parsed.Secrets),
	}
	if len(parsed.Secrets) > 0 {
		inspection.SaltBytes = len(parsed.Secrets[0].Salt)
		inspection.IVBytes = len(parsed.Secrets[0].IV)
	}
	for _, secret := range parsed.Secrets {
		if strings.HasPrefix(secret.AccountID, "mnemonic/") {
			inspection.MnemonicAccounts++
		}
	}
	return inspection
}

func extractSecretsJSON(value []byte) (json.RawMessage, error) {
	searchAt := 0
	for searchAt < len(value) {
		index := bytes.Index(value[searchAt:], valuePropertyMarker)
		if index < 0 {
			break
		}
		lengthAt := searchAt + index + len(valuePropertyMarker)
		length, size := binary.Uvarint(value[lengthAt:])
		remaining := len(value) - (lengthAt + size)
		//nolint:gosec // G115: remaining is guarded non-negative, and length is compared against it before the conversion.
		if size > 0 && remaining >= 0 && length <= uint64(remaining) {
			candidate := value[lengthAt+size : lengthAt+size+int(length)]
			var object map[string]json.RawMessage
			if json.Unmarshal(candidate, &object) == nil && len(object) > 0 {
				return append(json.RawMessage(nil), candidate...), nil
			}
		}
		searchAt = lengthAt
	}
	return nil, errors.New("Coinbase IndexedDB record does not contain a supported secrets value")
}

func byteArray(values []int) ([]byte, error) {
	result := make([]byte, len(values))
	for i, value := range values {
		if value < 0 || value > 255 {
			return nil, fmt.Errorf("byte value %d is out of range", value)
		}
		result[i] = byte(value)
	}
	return result, nil
}

func isSecretsRecordKey(key []byte) bool {
	prefix, encoded, ok := decodeKeyPrefix(key)
	if !ok || prefix.databaseID == 0 || prefix.objectStoreID == 0 || prefix.indexID != 1 {
		return false
	}
	if len(encoded) < 3 || encoded[0] != 4 { // IDB array key
		return false
	}
	count, countBytes := binary.Uvarint(encoded[1:])
	if countBytes <= 0 || count != 1 {
		return false
	}
	encoded = encoded[1+countBytes:]
	if len(encoded) < 2 || encoded[0] != 1 { // IDB string key
		return false
	}
	codeUnits, lengthBytes := binary.Uvarint(encoded[1:])
	if lengthBytes <= 0 || codeUnits != uint64(len("secrets-id")) {
		return false
	}
	encoded = encoded[1+lengthBytes:]
	return bytes.Equal(encoded, utf16BE("secrets-id"))
}

func utf16BE(value string) []byte {
	result := make([]byte, 0, len(value)*2)
	for _, character := range []byte(value) {
		result = append(result, 0, character)
	}
	return result
}
