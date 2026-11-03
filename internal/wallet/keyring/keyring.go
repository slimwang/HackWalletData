// Package keyring reads MetaMask's KeyringController vault, which Binance Wallet, OKX Wallet and Trust Wallet
// reuse: an @metamask/browser-passworder ciphertext that decrypts to the wallet's keyrings.
package keyring

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// minCiphertext is one byte of plaintext plus the 16-byte GCM tag; anything shorter cannot hold a vault.
const minCiphertext = 17

// Vault is a browser-passworder ciphertext: AES-256-GCM under a key PBKDF2 derives from the password.
type Vault struct {
	Data       []byte
	IV         []byte
	Salt       []byte
	Algorithm  string // keyMetadata.algorithm; "" in vaults older than key metadata
	Hash       string // keyMetadata.params.hash, upper-cased; "" means SHA-256
	Iterations int    // keyMetadata.params.iterations; 0 when not recorded
}

type vaultJSON struct {
	Data        string `json:"data"`
	IV          string `json:"iv"`
	Salt        string `json:"salt"`
	KeyMetadata struct {
		Algorithm string `json:"algorithm"`
		Params    struct {
			Hash       string `json:"hash"`
			Iterations int    `json:"iterations"`
		} `json:"params"`
	} `json:"keyMetadata"`
}

// ParseVault decodes browser-passworder JSON: base64 data, iv and salt, and the optional key metadata.
func ParseVault(raw []byte) (Vault, error) {
	var encoded vaultJSON
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return Vault{}, fmt.Errorf("parse vault JSON: %w", err)
	}
	if encoded.Data == "" || encoded.IV == "" || encoded.Salt == "" {
		return Vault{}, errors.New("vault is missing data, iv, or salt")
	}
	data, err := decodeBase64(encoded.Data)
	if err != nil {
		return Vault{}, fmt.Errorf("decode vault data: %w", err)
	}
	if len(data) < minCiphertext {
		return Vault{}, fmt.Errorf("vault ciphertext is %d bytes, too short for AES-GCM", len(data))
	}
	iv, err := decodeBase64(encoded.IV)
	if err != nil {
		return Vault{}, fmt.Errorf("decode vault iv: %w", err)
	}
	salt, err := decodeBase64(encoded.Salt)
	if err != nil {
		return Vault{}, fmt.Errorf("decode vault salt: %w", err)
	}
	return Vault{
		Data:       data,
		IV:         iv,
		Salt:       salt,
		Algorithm:  encoded.KeyMetadata.Algorithm,
		Hash:       strings.ToUpper(encoded.KeyMetadata.Params.Hash),
		Iterations: encoded.KeyMetadata.Params.Iterations,
	}, nil
}

// Open decrypts the vault with password; a password the GCM tag rejects is vault.ErrCandidateRejected.
func (v Vault) Open(password string) ([]byte, error) {
	newHash, err := hashFunc(v.Hash)
	if err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(newHash, password, v.Salt, v.Iterations, 32)
	if err != nil {
		return nil, fmt.Errorf("derive vault key: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(v.IV))
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, v.IV, v.Data, nil)
	if err != nil {
		return nil, vault.ErrCandidateRejected
	}
	return plaintext, nil
}

func hashFunc(name string) (func() hash.Hash, error) {
	switch name {
	case "", "SHA-256":
		return sha256.New, nil
	case "SHA-512":
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported PBKDF2 hash %q", name)
	}
}

// Mnemonics returns the mnemonic of each decrypted keyring of keyringType, or of every keyring when it is "".
// eth-hd-keyring serializes the mnemonic either as text or as an array of its bytes.
func Mnemonics(plaintext []byte, keyringType string) ([]string, error) {
	var keyrings []struct {
		Type string `json:"type"`
		Data struct {
			Mnemonic json.RawMessage `json:"mnemonic"`
		} `json:"data"`
	}
	if err := json.Unmarshal(plaintext, &keyrings); err != nil {
		return nil, fmt.Errorf("parse decrypted keyrings: %w", err)
	}
	var mnemonics []string
	for _, entry := range keyrings {
		if keyringType != "" && entry.Type != keyringType {
			continue
		}
		if phrase, ok := decodeMnemonic(entry.Data.Mnemonic); ok {
			mnemonics = append(mnemonics, phrase)
		}
	}
	return mnemonics, nil
}

func decodeMnemonic(raw json.RawMessage) (string, bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, true
	}
	var data []byte // a JSON array decodes element by element, rejecting any value outside 0–255
	if json.Unmarshal(raw, &data) == nil {
		return string(data), true
	}
	return "", false
}

// Unquote returns the JSON a stored value holds; extensions sometimes persist it as a JSON-encoded string.
func Unquote(value []byte) ([]byte, error) {
	if !json.Valid(value) {
		return nil, errors.New("stored value is not JSON")
	}
	if value[0] != '"' {
		return bytes.Clone(value), nil
	}
	var inner string
	if err := json.Unmarshal(value, &inner); err != nil {
		return nil, err
	}
	if !json.Valid([]byte(inner)) {
		return nil, errors.New("stored string does not hold JSON")
	}
	return []byte(inner), nil
}

// decodeBase64 accepts padded and unpadded base64, as extensions write both.
func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}
