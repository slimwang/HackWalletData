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

// Phantom records kdf, iterations, digest, salt and nonce, but not its scrypt cost, so these come from the
// distributed extension. A change on Phantom's side looks like a wrong password, so Inspect labels them assumed.
const (
	assumedSource = "assumed-from-extension-code"

	scryptN         = 1 << 12
	scryptR         = 8
	scryptP         = 1
	derivedKeyBytes = 32
	nonceBytes      = 24
	saltBytes       = 16
)

// errUnauthenticated is a box whose Poly1305 tag rejects the key it was opened with.
var errUnauthenticated = errors.New("XSalsa20-Poly1305 authentication failed")

// envelope is the raw vault this build records: one seed record beside the master-key record that opens it.
type envelope struct {
	EncryptionKeyStorageKey string          `json:"encryption_key_storage_key"`
	EncryptionKey           json.RawMessage `json:"encryption_key"`
	SeedStorageKey          string          `json:"seed_storage_key"`
	Seed                    json.RawMessage `json:"seed"`
}

// encryptedText is how Phantom stores a sealed value, every byte field base58-encoded.
type encryptedText struct {
	Encrypted  string `json:"encrypted"`
	Nonce      string `json:"nonce"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Digest     string `json:"digest"`
}

// box is a decoded encryptedText: a NaCl secretbox under a key scrypt derives from a password.
type box struct {
	ciphertext []byte
	nonce      [nonceBytes]byte
	salt       []byte
	kdf        string
	iterations int    // recorded by Phantom but unused by scrypt
	digest     string // likewise
}

type parsedVault struct {
	seedIdentifier string
	masterKey      box // sealed under the password
	seed           box // sealed under the master key
}

type boxInspection struct {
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

type inspection struct {
	SeedIdentifier string        `json:"seed_identifier"`
	Layers         int           `json:"encryption_layers"`
	MasterKey      boxInspection `json:"master_key"`
	Seed           boxInspection `json:"seed"`
}

func parse(raw json.RawMessage) (parsedVault, error) {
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
	var keyRecord struct {
		Version      int           `json:"version"`
		EncryptedKey encryptedText `json:"encryptedKey"`
	}
	if err := json.Unmarshal(stored.EncryptionKey, &keyRecord); err != nil {
		return parsedVault{}, fmt.Errorf("parse encryption-key record: %w", err)
	}
	if keyRecord.Version != 1 {
		return parsedVault{}, fmt.Errorf("unsupported encryption-key version %d", keyRecord.Version)
	}
	var seedRecord struct {
		Version int           `json:"version"`
		Content encryptedText `json:"content"`
	}
	if err := json.Unmarshal(stored.Seed, &seedRecord); err != nil {
		return parsedVault{}, fmt.Errorf("parse seed record: %w", err)
	}
	if seedRecord.Version != 1 {
		return parsedVault{}, fmt.Errorf("unsupported seed-record version %d", seedRecord.Version)
	}
	masterKey, err := decodeBox(keyRecord.EncryptedKey)
	if err != nil {
		return parsedVault{}, fmt.Errorf("master key: %w", err)
	}
	seed, err := decodeBox(seedRecord.Content)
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
	sealed := box{ciphertext: ciphertext, salt: salt, kdf: text.KDF, iterations: text.Iterations, digest: text.Digest}
	copy(sealed.nonce[:], nonce)
	return sealed, nil
}

// open derives the box key from password with scrypt and authenticates the box with it.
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

func (b box) inspect() boxInspection {
	return boxInspection{
		KDF:                b.kdf,
		ScryptParamsSource: assumedSource,
		ScryptN:            scryptN,
		ScryptR:            scryptR,
		ScryptP:            scryptP,
		DerivedKeyBytes:    derivedKeyBytes,
		Cipher:             "xsalsa20-poly1305",
		NonceBytes:         len(b.nonce),
		EncryptedBytes:     len(b.ciphertext),
		MetadataIterations: b.iterations,
		MetadataDigest:     b.digest,
	}
}

func (v parsedVault) Inspect() any {
	return inspection{
		SeedIdentifier: v.seedIdentifier,
		Layers:         2,
		MasterKey:      v.masterKey.inspect(),
		Seed:           v.seed.inspect(),
	}
}

// Unlock rejects the password only at the master key: a seed that then fails to authenticate is corrupt.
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
		return nil, fmt.Errorf("authenticate seed record: %w", err)
	}
	return v.recoverSeed(plaintext)
}

// recoverSeed turns the decrypted seed's entropy into its mnemonic, after checking the seed is the one named.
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

// decodeEntropy reads the object JSON.stringify writes for a Uint8Array, keyed "0", "1", and so on, or the plain
// array of bytes; either way the length must be one BIP-39 allows.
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
