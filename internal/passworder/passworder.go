package passworder

import (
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

const (
	minCiphertext = 17
	keyBytes      = 32
)

type Vault struct {
	Data       []byte
	IV         []byte
	Salt       []byte
	Algorithm  string
	Hash       string
	Iterations int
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

func Parse(raw []byte) (Vault, error) {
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

func (v Vault) Open(password string) ([]byte, error) {
	newHash, err := hashFunc(v.Hash)
	if err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(newHash, password, v.Salt, v.Iterations, keyBytes)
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

func (v Vault) Layer(name string, params vault.ParamSource) vault.Layer {
	return vault.Layer{
		Name: name,
		KDF: vault.KDF{
			Algorithm:  kdfAlgorithm(v.Hash),
			Iterations: v.Iterations,
			SaltBytes:  len(v.Salt),
			KeyBytes:   keyBytes,
			Params:     params,
		},
		Cipher: vault.Cipher{Algorithm: vault.AES256GCM, NonceBytes: len(v.IV), DataBytes: len(v.Data)},
	}
}

func kdfAlgorithm(hashName string) vault.KDFAlgorithm {
	switch hashName {
	case "", "SHA-256":
		return vault.PBKDF2SHA256
	case "SHA-512":
		return vault.PBKDF2SHA512
	default:
		return vault.KDFAlgorithm("pbkdf2-" + strings.ToLower(strings.ReplaceAll(hashName, "-", "")))
	}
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

func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}
