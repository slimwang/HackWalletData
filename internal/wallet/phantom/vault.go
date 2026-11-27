package phantom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	scryptN         = 1 << 12
	scryptR         = 8
	scryptP         = 1
	derivedKeyBytes = 32
	nonceBytes      = 24
	saltBytes       = 16
)

var errUnauthenticated = errors.New("XSalsa20-Poly1305 authentication failed")

type envelope struct {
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

type box struct {
	ciphertext []byte
	nonce      [nonceBytes]byte
	salt       []byte
	iterations int
	digest     string
}

type parsedVault struct {
	seedIdentifier string
	masterKey      box
	seed           box
}

type seedDetails struct {
	SeedIdentifier    string           `json:"seed_identifier"`
	UnusedKDFMetadata []unusedMetadata `json:"unused_kdf_metadata"`
}

type unusedMetadata struct {
	Layer      string `json:"layer"`
	Iterations int    `json:"iterations"`
	Digest     string `json:"digest"`
}

func parse(raw []byte) (parsedVault, error) {
	var stored envelope
	if err := json.Unmarshal(raw, &stored); err != nil {
		return parsedVault{}, fmt.Errorf("parse vault envelope: %w", err)
	}
	if stored.EncryptionKeyStorageKey != encryptionKeyName {
		return parsedVault{}, fmt.Errorf("unexpected encryption-key storage key %q", stored.EncryptionKeyStorageKey)
	}
	seedIdentifier, ok := strings.CutPrefix(stored.SeedStorageKey, seedKeyPrefix)
	if !ok || seedIdentifier == "" {
		return parsedVault{}, fmt.Errorf("unexpected seed storage key %q", stored.SeedStorageKey)
	}
	var keyEntry struct {
		Version      int           `json:"version"`
		EncryptedKey encryptedText `json:"encryptedKey"`
	}
	if err := json.Unmarshal(stored.EncryptionKey, &keyEntry); err != nil {
		return parsedVault{}, fmt.Errorf("parse encryption-key entry: %w", err)
	}
	if keyEntry.Version != 1 {
		return parsedVault{}, fmt.Errorf("unsupported encryption-key version %d", keyEntry.Version)
	}
	var seedEntry struct {
		Version int           `json:"version"`
		Content encryptedText `json:"content"`
	}
	if err := json.Unmarshal(stored.Seed, &seedEntry); err != nil {
		return parsedVault{}, fmt.Errorf("parse seed entry: %w", err)
	}
	if seedEntry.Version != 1 {
		return parsedVault{}, fmt.Errorf("unsupported seed-entry version %d", seedEntry.Version)
	}
	masterKey, err := decodeBox(keyEntry.EncryptedKey)
	if err != nil {
		return parsedVault{}, fmt.Errorf("master key: %w", err)
	}
	seed, err := decodeBox(seedEntry.Content)
	if err != nil {
		return parsedVault{}, fmt.Errorf("seed: %w", err)
	}
	return parsedVault{seedIdentifier: seedIdentifier, masterKey: masterKey, seed: seed}, nil
}

func decodeBox(text encryptedText) (box, error) {
	if text.KDF != "scrypt" {
		return box{}, fmt.Errorf("unsupported KDF %q", text.KDF)
	}
	if text.Encrypted == "" || text.Nonce == "" || text.Salt == "" {
		return box{}, errors.New("missing encrypted, nonce, or salt")
	}
	nonce, err := decodeBase58(text.Nonce)
	if err != nil {
		return box{}, fmt.Errorf("decode nonce: %w", err)
	}
	if len(nonce) != nonceBytes {
		return box{}, fmt.Errorf("nonce is %d bytes, want %d", len(nonce), nonceBytes)
	}
	salt, err := decodeBase58(text.Salt)
	if err != nil {
		return box{}, fmt.Errorf("decode salt: %w", err)
	}
	if len(salt) != saltBytes {
		return box{}, fmt.Errorf("salt is %d bytes, want %d", len(salt), saltBytes)
	}
	ciphertext, err := decodeBase58(text.Encrypted)
	if err != nil {
		return box{}, fmt.Errorf("decode ciphertext: %w", err)
	}
	if len(ciphertext) <= secretbox.Overhead {
		return box{}, fmt.Errorf("ciphertext is %d bytes, too short for a secretbox", len(ciphertext))
	}
	sealed := box{ciphertext: ciphertext, salt: salt, iterations: text.Iterations, digest: text.Digest}
	copy(sealed.nonce[:], nonce)
	return sealed, nil
}

func (b box) open(password []byte) ([]byte, error) {
	derived, err := scrypt.Key(password, b.salt, scryptN, scryptR, scryptP, derivedKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	var key [derivedKeyBytes]byte
	copy(key[:], derived)
	clear(derived)
	defer clear(key[:])
	plaintext, ok := secretbox.Open(nil, b.ciphertext, &b.nonce, &key)
	if !ok {
		return nil, errUnauthenticated
	}
	return plaintext, nil
}

func (b box) layer(name string) vault.Layer {
	return vault.Layer{
		Name: name,
		KDF: vault.KDF{
			Algorithm: vault.Scrypt, N: scryptN, R: scryptR, P: scryptP,
			SaltBytes: len(b.salt), KeyBytes: derivedKeyBytes, Params: vault.ParamsAssumed,
		},
		Cipher: vault.Cipher{Algorithm: vault.XSalsa20Poly1305, NonceBytes: len(b.nonce), DataBytes: len(b.ciphertext)},
	}
}

func (b box) unusedMetadata(name string) unusedMetadata {
	return unusedMetadata{Layer: name, Iterations: b.iterations, Digest: b.digest}
}

func (v parsedVault) Describe() vault.Description {
	return vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers:         []vault.Layer{v.masterKey.layer("master_key"), v.seed.layer("seed")},
		Details: seedDetails{
			SeedIdentifier:    v.seedIdentifier,
			UnusedKDFMetadata: []unusedMetadata{v.masterKey.unusedMetadata("master_key"), v.seed.unusedMetadata("seed")},
		},
	}
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	masterKey, err := v.masterKey.open([]byte(password))
	if errors.Is(err, errUnauthenticated) {
		return nil, vault.ErrCandidateRejected
	}
	if err != nil {
		return nil, err
	}
	defer clear(masterKey)
	if len(masterKey) != derivedKeyBytes {
		return nil, fmt.Errorf("decrypted master key is %d bytes, want %d", len(masterKey), derivedKeyBytes)
	}
	plaintext, err := v.seed.open(masterKey)
	if err != nil {
		return nil, fmt.Errorf("authenticate seed entry: %w", err)
	}
	return v.recoverSeed(plaintext)
}

func (v parsedVault) recoverSeed(plaintext []byte) ([]string, error) {
	var seed struct {
		Version    int             `json:"version"`
		Identifier string          `json:"identifier"`
		Entropy    json.RawMessage `json:"entropy"`
	}
	if err := json.Unmarshal(plaintext, &seed); err != nil {
		return nil, fmt.Errorf("parse decrypted seed: %w", err)
	}
	if seed.Version != 1 {
		return nil, fmt.Errorf("unsupported decrypted seed version %d", seed.Version)
	}
	if seed.Identifier == "" || seed.Identifier != v.seedIdentifier {
		return nil, errors.New("decrypted seed identifier does not match its storage key")
	}
	entropy, err := decodeEntropy(seed.Entropy)
	if err != nil {
		return nil, err
	}
	phrase, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return nil, fmt.Errorf("convert entropy to a BIP-39 mnemonic: %w", err)
	}
	return mnemonic.Valid([]string{phrase})
}

func decodeEntropy(raw json.RawMessage) ([]byte, error) {
	var entropy []byte
	switch trimmed := bytes.TrimSpace(raw); {
	case bytes.HasPrefix(trimmed, []byte("{")):
		var indexed map[string]uint8
		if err := json.Unmarshal(trimmed, &indexed); err != nil {
			return nil, fmt.Errorf("parse entropy: %w", err)
		}
		entropy = make([]byte, len(indexed))
		for i := range entropy {
			value, ok := indexed[strconv.Itoa(i)]
			if !ok {
				return nil, fmt.Errorf("entropy is missing byte %d", i)
			}
			entropy[i] = value
		}
	case bytes.HasPrefix(trimmed, []byte("[")):
		if err := json.Unmarshal(trimmed, &entropy); err != nil {
			return nil, fmt.Errorf("parse entropy: %w", err)
		}
	default:
		return nil, errors.New("seed has no supported entropy representation")
	}
	switch len(entropy) {
	case 16, 20, 24, 28, 32:
		return entropy, nil
	default:
		return nil, fmt.Errorf("entropy is %d bytes, which no BIP-39 mnemonic has", len(entropy))
	}
}
