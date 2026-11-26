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

// envelope is the raw vault this build records: the IndexedDB entry exactly as stored, key and value.
type envelope struct {
	EntryKeyBase64   string `json:"entry_key_base64"`
	EntryValueBase64 string `json:"entry_value_base64"`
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
	accounts int // every account in the entry, including any left out of secrets
	secrets  []secret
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
	key, err := base64.StdEncoding.DecodeString(stored.EntryKeyBase64)
	if err != nil {
		return parsedVault{}, fmt.Errorf("decode IndexedDB key: %w", err)
	}
	if !isSecretsEntryKey(key) {
		return parsedVault{}, errors.New("IndexedDB entry is not secrets-id")
	}
	value, err := base64.StdEncoding.DecodeString(stored.EntryValueBase64)
	if err != nil {
		return parsedVault{}, fmt.Errorf("decode IndexedDB value: %w", err)
	}
	encoded, err := secretsJSON(value)
	if err != nil {
		return parsedVault{}, err
	}
	var accounts map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &accounts); err != nil {
		return parsedVault{}, fmt.Errorf("parse secrets: %w", err)
	}
	if len(accounts) == 0 {
		return parsedVault{}, errors.New("secrets entry is empty")
	}
	parsed := parsedVault{accounts: len(accounts)}
	for _, accountID := range slices.Sorted(maps.Keys(accounts)) {
		account, err := parseSecret(accountID, accounts[accountID])
		switch {
		case err == nil:
			parsed.secrets = append(parsed.secrets, account)
		case isMnemonicAccount(accountID):
			return parsedVault{}, err
		default:
			// Only mnemonic accounts are decrypted, so another one in a shape this build does not know is left out.
		}
	}
	return parsed, nil
}

func parseSecret(accountID string, raw json.RawMessage) (secret, error) {
	var encoded secretJSON
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return secret{}, fmt.Errorf("parse secret for %q: %w", accountID, err)
	}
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
	return isMnemonicAccount(s.accountID)
}

func isMnemonicAccount(accountID string) bool {
	return strings.HasPrefix(accountID, mnemonicAccountPrefix)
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
	counts := secretCounts{EncryptedSecrets: v.accounts}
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
