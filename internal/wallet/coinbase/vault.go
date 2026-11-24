package coinbase

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

// Coinbase does not record its iteration count, so it comes from the distributed extension. A change on
// Coinbase's side looks like a wrong password, so Describe reports it as assumed.
const (
	iterations = 300000

	mnemonicAccountPrefix = "mnemonic/"
	saltBytes             = 32
	ivBytes               = 12
	keyBytes              = 32 // AES-256
)

// envelope is the raw vault this build records: the IndexedDB entry exactly as stored. Its JSON names are part of
// the .hwd format, so they keep the word record.
type envelope struct {
	RecordKeyBase64   string `json:"record_key_base64"`
	RecordValueBase64 string `json:"record_value_base64"`
}

type secretJSON struct {
	Mnemonic   string `json:"mnemonic"`
	Secret     string `json:"secret,omitempty"`
	Salt       []byte `json:"salt"`       // a JSON array of bytes
	PasswordIV []byte `json:"passwordIv"` // likewise
}

// secret is one account's AES-256-GCM ciphertext under a key PBKDF2 derives from the password.
type secret struct {
	accountID string
	data      []byte
	salt      []byte
	iv        []byte
}

// parsedVault holds the secrets in account order, so recovery yields phrases in a stable order.
type parsedVault struct {
	secrets []secret
}

// secretCounts is what inspect reports beside the one layer every secret shares.
type secretCounts struct {
	EncryptedSecrets int `json:"encrypted_secrets"`
	MnemonicSecrets  int `json:"mnemonic_secrets"`
}

func parse(raw []byte) (parsedVault, error) {
	var stored envelope
	if err := json.Unmarshal(raw, &stored); err != nil {
		return parsedVault{}, fmt.Errorf("parse vault envelope: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(stored.RecordKeyBase64)
	if err != nil {
		return parsedVault{}, fmt.Errorf("decode IndexedDB key: %w", err)
	}
	if !isSecretsEntryKey(key) {
		return parsedVault{}, errors.New("IndexedDB entry is not secrets-id")
	}
	value, err := base64.StdEncoding.DecodeString(stored.RecordValueBase64)
	if err != nil {
		return parsedVault{}, fmt.Errorf("decode IndexedDB value: %w", err)
	}
	encoded, err := secretsJSON(value)
	if err != nil {
		return parsedVault{}, err
	}
	var accounts map[string]secretJSON
	if err := json.Unmarshal(encoded, &accounts); err != nil {
		return parsedVault{}, fmt.Errorf("parse secrets: %w", err)
	}
	if len(accounts) == 0 {
		return parsedVault{}, errors.New("secrets entry is empty")
	}
	var parsed parsedVault
	for _, accountID := range slices.Sorted(maps.Keys(accounts)) {
		account, err := parseSecret(accountID, accounts[accountID])
		if err != nil {
			return parsedVault{}, err
		}
		parsed.secrets = append(parsed.secrets, account)
	}
	return parsed, nil
}

func parseSecret(accountID string, encoded secretJSON) (secret, error) {
	ciphertext := cmp.Or(encoded.Mnemonic, encoded.Secret)
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil || len(data) < 16 {
		return secret{}, fmt.Errorf("invalid encrypted secret for %q", accountID)
	}
	if len(encoded.Salt) != saltBytes {
		return secret{}, fmt.Errorf("invalid salt for %q", accountID)
	}
	if len(encoded.PasswordIV) != ivBytes {
		return secret{}, fmt.Errorf("invalid passwordIv for %q", accountID)
	}
	return secret{accountID: accountID, data: data, salt: encoded.Salt, iv: encoded.PasswordIV}, nil
}

func (s secret) holdsMnemonic() bool {
	return strings.HasPrefix(s.accountID, mnemonicAccountPrefix)
}

func (s secret) open(password string) ([]byte, error) {
	key, err := pbkdf2.Key(sha256.New, password, s.salt, iterations, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(s.iv))
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, s.iv, s.data, nil)
	if err != nil {
		return nil, vault.ErrCandidateRejected
	}
	return plaintext, nil
}

// Describe reports one layer for every secret, as parse holds them all to the same salt and nonce sizes.
func (v parsedVault) Describe() vault.Description {
	counts := secretCounts{EncryptedSecrets: len(v.secrets)}
	for _, account := range v.secrets {
		if account.holdsMnemonic() {
			counts.MnemonicSecrets++
		}
	}
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers: []vault.Layer{{
			Name: "secret",
			KDF: vault.KDF{
				Algorithm: vault.PBKDF2SHA256, Iterations: iterations, SaltBytes: saltBytes, KeyBytes: keyBytes,
				Params: vault.ParamsAssumed,
			},
			Cipher: vault.Cipher{Algorithm: vault.AES256GCM, NonceBytes: ivBytes},
		}},
		Details: counts,
	}
}

// Unlock decrypts every mnemonic account; the password is wrong only if it opens none of them.
func (v parsedVault) Unlock(password string) ([]string, error) {
	accounts := 0
	var phrases []string
	for _, account := range v.secrets {
		if !account.holdsMnemonic() {
			continue
		}
		accounts++
		plaintext, err := account.open(password)
		if errors.Is(err, vault.ErrCandidateRejected) {
			continue
		}
		if err != nil {
			return nil, err
		}
		phrases = append(phrases, string(plaintext))
	}
	switch {
	case accounts == 0:
		return nil, errors.New("vault holds no mnemonic account")
	case len(phrases) == 0:
		return nil, vault.ErrCandidateRejected
	default:
		return mnemonic.Valid(phrases)
	}
}
