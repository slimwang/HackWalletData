package phantom

import (
	"encoding/json"
	"math/big"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	parsed, err := parse(raw)
	require.NoError(t, err)
	return parsed
}

func TestUnlockAndDescribe(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct password", "seed-one", 1))

	got, err := parsed.Unlock("correct password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	description := parsed.Describe()
	require.Len(t, description.Layers, 2)
	assert.Equal(t, vault.Layer{
		Name: "master_key",
		KDF: vault.KDF{
			Algorithm: vault.Scrypt, N: 4096, R: 8, P: 1, SaltBytes: 16, KeyBytes: 32, Params: vault.ParamsAssumed,
		},
		Cipher: vault.Cipher{Algorithm: vault.XSalsa20Poly1305, NonceBytes: 24, DataBytes: 32 + secretbox.Overhead},
	}, description.Layers[0])
	assert.Equal(t, "seed", description.Layers[1].Name)
	assert.Equal(t, seedDetails{
		SeedIdentifier: "seed-one",
		UnusedKDFMetadata: []unusedMetadata{
			{Layer: "master_key", Iterations: 10000, Digest: "sha256"},
			{Layer: "seed", Iterations: 10000, Digest: "sha256"},
		},
	}, description.Details)
}

func TestUnlockRejectsAWrongPassword(t *testing.T) {
	_, err := parseTestVault(t, makeTestEnvelope(t, "correct", "seed-one", 2)).Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

// The password only opens the master key; a seed that then fails to authenticate is corrupt, not a wrong guess.
func TestUnlockReportsACorruptSeedAsAnError(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct", "seed-one", 3))
	parsed.seed.ciphertext[len(parsed.seed.ciphertext)-1] ^= 1

	_, err := parsed.Unlock("correct")

	require.ErrorIs(t, err, errUnauthenticated)
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestRecoverSeed(t *testing.T) {
	entropy, err := bip39.EntropyFromMnemonic(wallettest.Mnemonic)
	require.NoError(t, err)
	byteArray := make([]int, len(entropy))
	for i, value := range entropy {
		byteArray[i] = int(value)
	}
	parsed := parsedVault{seedIdentifier: "seed-one"}
	for _, testCase := range []struct {
		name, plaintext string
		wantErr         bool
	}{
		{name: "entropy object", plaintext: string(seedPlaintext(t, "seed-one", entropyObject(entropy)))},
		{name: "entropy array", plaintext: string(wallettest.JSON(t, map[string]any{"version": 1, "identifier": "seed-one", "entropy": byteArray}))},
		{name: "incomplete object", plaintext: `{"version":1,"identifier":"seed-one","entropy":{"0":1,"2":3}}`, wantErr: true},
		{name: "byte out of range", plaintext: `{"version":1,"identifier":"seed-one","entropy":[256]}`, wantErr: true},
		{name: "no entropy", plaintext: `{"version":1,"identifier":"seed-one","entropy":"AAAA"}`, wantErr: true},
		{name: "other seed", plaintext: string(seedPlaintext(t, "inside", entropyObject(entropy))), wantErr: true},
		{name: "other version", plaintext: `{"version":2,"identifier":"seed-one","entropy":[]}`, wantErr: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := parsed.recoverSeed([]byte(testCase.plaintext))
			if testCase.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{wallettest.Mnemonic}, got)
		})
	}
}

func TestExtractReturnsOneVaultPerSeed(t *testing.T) {
	first := decodeTestEnvelope(t, makeTestEnvelope(t, "password", "seed-one", 4))
	second := decodeTestEnvelope(t, makeTestEnvelope(t, "password", "seed-two", 5))
	db := wallettest.OpenDB(t, map[string][]byte{
		encryptionKeyName:             first.EncryptionKey,
		first.SeedStorageKey:          first.Seed,
		second.SeedStorageKey:         second.Seed,
		seedKeyPrefix + "unsupported": []byte(`{"version":2}`),
		"unrelated":                   []byte(`{}`),
	}, nil)

	vaults, skipped, err := Extract(db)

	require.NoError(t, err)
	require.Len(t, vaults, 2)
	for i, want := range []string{"seed-one", "seed-two"} {
		assert.Equal(t, want, parseTestVault(t, vaults[i]).seedIdentifier)
	}
	require.Len(t, skipped, 1, "a seed this build cannot parse is skipped, not fatal")
	assert.ErrorContains(t, skipped[0], seedKeyPrefix+"unsupported")
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	_, _, err := Extract(wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, nil))

	require.ErrorIs(t, err, vault.ErrNotFound)
}

func TestBase58LeadingZeroes(t *testing.T) {
	want := []byte{0, 0, 1, 2, 3, 255}
	got, err := decodeBase58(encodeBase58(want))
	require.NoError(t, err)
	assert.Equalf(t, want, got, "decoded %v, want %v", got, want)
	_, err = decodeBase58("0OIl")
	require.Error(t, err, "expected invalid base58 characters to fail")
}

// entropyObject is entropy as JSON.stringify writes a Uint8Array: an object keyed by decimal index.
func entropyObject(entropy []byte) map[string]byte {
	indexed := make(map[string]byte, len(entropy))
	for i, value := range entropy {
		indexed[strconv.Itoa(i)] = value
	}
	return indexed
}

func seedPlaintext(t *testing.T, identifier string, entropy any) []byte {
	t.Helper()
	return wallettest.JSON(t, map[string]any{"version": 1, "identifier": identifier, "name": "Test", "entropy": entropy})
}

// makeTestEnvelope seals a made-up master key under password and the test mnemonic's seed under that key.
func makeTestEnvelope(t *testing.T, password, seedIdentifier string, discriminator byte) json.RawMessage {
	t.Helper()
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	entropy, err := bip39.EntropyFromMnemonic(wallettest.Mnemonic)
	require.NoError(t, err)
	return wallettest.JSON(t, envelope{
		EncryptionKeyStorageKey: encryptionKeyName,
		EncryptionKey:           wallettest.JSON(t, map[string]any{"version": 1, "encryptedKey": sealTest(t, masterKey, []byte(password), discriminator)}),
		SeedStorageKey:          seedKeyPrefix + seedIdentifier,
		Seed: wallettest.JSON(t, map[string]any{
			"version": 1, "content": sealTest(t, seedPlaintext(t, seedIdentifier, entropyObject(entropy)), masterKey, discriminator+40),
		}),
	})
}

func decodeTestEnvelope(t *testing.T, raw json.RawMessage) envelope {
	t.Helper()
	var stored envelope
	require.NoError(t, json.Unmarshal(raw, &stored))
	return stored
}

func sealTest(t *testing.T, plaintext, password []byte, discriminator byte) encryptedText {
	t.Helper()
	salt := make([]byte, 16)
	nonceBytes := make([]byte, 24)
	for i := range salt {
		salt[i] = byte(i) + discriminator
	}
	for i := range nonceBytes {
		nonceBytes[i] = byte(i) + discriminator + 17
	}
	derivedKey, err := scrypt.Key(password, salt, scryptN, scryptR, scryptP, derivedKeyBytes)
	require.NoError(t, err)
	var key [32]byte
	copy(key[:], derivedKey)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	return encryptedText{
		Encrypted: encodeBase58(secretbox.Seal(nil, plaintext, &nonce, &key)),
		Nonce:     encodeBase58(nonceBytes), KDF: "scrypt", Salt: encodeBase58(salt),
		Iterations: 10000, Digest: "sha256",
	}
}

func encodeBase58(value []byte) string {
	number := new(big.Int).SetBytes(value)
	base := big.NewInt(58)
	zero := new(big.Int)
	modulus := new(big.Int)
	var encoded []byte
	for number.Cmp(zero) > 0 {
		number.DivMod(number, base, modulus)
		encoded = append(encoded, base58Alphabet[modulus.Int64()])
	}
	for _, item := range value {
		if item != 0 {
			break
		}
		encoded = append(encoded, '1')
	}
	for left, right := 0, len(encoded)-1; left < right; left, right = left+1, right-1 {
		encoded[left], encoded[right] = encoded[right], encoded[left]
	}
	return string(encoded)
}
