package coinbase

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/hackwalletdata/internal/indexeddb"
	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

// secretsKey is the IndexedDB key of the ["secrets-id"] record in object store 12 of database 2.
var secretsKey = append([]byte{0, 2, 12, 1, idbArrayKey, 1, idbStringKey, 10}, utf16BE(secretsRecordName)...)

// makeTestRecord encrypts each account's plaintext as Coinbase does and wraps them in a V8-like record value.
func makeTestRecord(t *testing.T, password string, plaintexts map[string]string) []byte {
	t.Helper()
	accounts := make(map[string]map[string]any, len(plaintexts))
	index := 0
	for accountID, plaintext := range plaintexts {
		salt := make([]byte, saltBytes)
		iv := make([]byte, ivBytes)
		for i := range salt {
			salt[i] = byte(index + i + 1)
		}
		for i := range iv {
			iv[i] = byte(index + i + 41)
		}
		key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
		require.NoError(t, err)
		accounts[accountID] = map[string]any{
			"mnemonic":   base64.StdEncoding.EncodeToString(wallettest.SealGCM(t, key, iv, []byte(plaintext))),
			"salt":       wallettest.ByteArray(string(salt)),
			"passwordIv": wallettest.ByteArray(string(iv)),
		}
		index++
	}
	secrets := wallettest.JSON(t, accounts)
	value := append([]byte{0xff, 0x15, 0x6f}, valuePropertyMarker...)
	value = binary.AppendUvarint(value, uint64(len(secrets)))
	value = append(value, secrets...)
	return append(value, 0x7b, 0x01)
}

func makeTestEnvelope(t *testing.T, password string, plaintexts map[string]string) json.RawMessage {
	t.Helper()
	return wallettest.JSON(t, envelope{
		RecordKeyBase64:   base64.StdEncoding.EncodeToString(secretsKey),
		RecordValueBase64: base64.StdEncoding.EncodeToString(makeTestRecord(t, password, plaintexts)),
	})
}

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	v, err := parse(raw)
	require.NoError(t, err)
	return v
}

func TestUnlockAndInspect(t *testing.T) {
	v := parseTestVault(t, makeTestEnvelope(t, "correct password", map[string]string{
		"mnemonic/ETH/0x1234": wallettest.Mnemonic,
		"mnemonic/SOL/0x5678": wallettest.Mnemonic,
		"privateKey/0x9abc":   "not a phrase",
	}))

	got, err := v.Unlock("correct password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got, "the same phrase in two accounts is recovered once")
	assert.Equal(t, inspection{
		KDF: "pbkdf2-sha256", Iterations: iterations, IterationsSource: assumedSource, Cipher: "aes-256-gcm",
		EncryptedSecrets: 3, MnemonicAccounts: 2, SaltBytes: saltBytes, IVBytes: ivBytes,
	}, v.Inspect())
}

func TestUnlockRejectsAWrongPassword(t *testing.T) {
	v := parseTestVault(t, makeTestEnvelope(t, "correct", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic}))

	_, err := v.Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestUnlockRejectsAnInvalidMnemonic(t *testing.T) {
	v := parseTestVault(t, makeTestEnvelope(t, "pw", map[string]string{
		"mnemonic/ETH/0x1234": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
	}))

	_, err := v.Unlock("pw")

	require.ErrorIs(t, err, mnemonic.ErrNone)
}

func TestUnlockNeedsAMnemonicAccount(t *testing.T) {
	v := parseTestVault(t, makeTestEnvelope(t, "pw", map[string]string{"privateKey/0x9abc": "key"}))

	_, err := v.Unlock("pw")

	require.ErrorContains(t, err, "no mnemonic account")
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestParseRejectsAnUnrelatedIndexedDBRecord(t *testing.T) {
	var stored envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "pw", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic}), &stored))
	stored.RecordKeyBase64 = base64.StdEncoding.EncodeToString(utf16BE("another-id"))

	_, err := parse(wallettest.JSON(t, stored))

	require.ErrorContains(t, err, "not secrets-id")
}

func TestExtractReadsTheSecretsRecordAsStored(t *testing.T) {
	value := makeTestRecord(t, "password", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic})
	db := wallettest.OpenDB(t, map[string][]byte{string(secretsKey): value}, &opt.Options{Comparer: indexeddb.Comparer{}})

	vaults, skipped, err := Wallet{}.Extract(db)

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	assert.Equal(t, base64.StdEncoding.EncodeToString(secretsKey), stored.RecordKeyBase64)
	assert.Equal(t, base64.StdEncoding.EncodeToString(value), stored.RecordValueBase64)
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	db := wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, &opt.Options{Comparer: indexeddb.Comparer{}})

	_, _, err := Wallet{}.Extract(db)

	require.ErrorIs(t, err, vault.ErrNone)
}

// A secrets record in a shape the parser rejects means the format changed, so it must not pass for a missing vault.
func TestExtractReportsAnUnrecognizedSecretsRecord(t *testing.T) {
	value := append(append([]byte{}, valuePropertyMarker...), 0xff, 0xff)
	db := wallettest.OpenDB(t, map[string][]byte{string(secretsKey): value}, &opt.Options{Comparer: indexeddb.Comparer{}})

	_, _, err := Wallet{}.Extract(db)

	require.ErrorContains(t, err, "no supported secrets value")
	require.NotErrorIs(t, err, vault.ErrNone)
}

func TestWalletIdentity(t *testing.T) {
	assert.Equal(t, Name, Wallet{}.Name())
	assert.Equal(t, ExtensionID, Wallet{}.ExtensionID())
	assert.Equal(t, Format, Wallet{}.Format())
	assert.Equal(t, vault.IndexedDB, Wallet{}.Storage())
}
