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
	"github.com/slimwang/hackwalletdata/internal/wallettest"
)

// secretsKey is the LevelDB key of the entry holding record ["secrets-id"] in object store 12 of database 2.
var secretsKey = append([]byte{0, 2, 12, indexeddb.ObjectStoreDataIndexID}, secretsIDBKey...)

// makeTestSecretsValue encrypts each account's plaintext as Coinbase does and wraps them in a V8-like value.
func makeTestSecretsValue(t *testing.T, password string, plaintexts map[string]string) []byte {
	t.Helper()
	return wrapTestSecrets(t, makeTestAccounts(t, password, plaintexts))
}

func makeTestAccounts(t *testing.T, password string, plaintexts map[string]string) map[string]any {
	t.Helper()
	accounts := make(map[string]any, len(plaintexts))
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
	return accounts
}

// wrapTestSecrets stores accounts as Coinbase does: their JSON inside a V8-like value.
func wrapTestSecrets(t *testing.T, accounts map[string]any) []byte {
	t.Helper()
	secrets := wallettest.JSON(t, accounts)
	value := append([]byte{0xff, 0x15, 0x6f}, valuePropertyMarker...)
	value = binary.AppendUvarint(value, uint64(len(secrets)))
	value = append(value, secrets...)
	return append(value, 0x7b, 0x01)
}

func makeTestEnvelope(t *testing.T, password string, plaintexts map[string]string) json.RawMessage {
	t.Helper()
	return testEnvelopeOf(t, makeTestSecretsValue(t, password, plaintexts))
}

func testEnvelopeOf(t *testing.T, value []byte) json.RawMessage {
	t.Helper()
	return wallettest.JSON(t, envelope{
		EntryKeyBase64:   base64.StdEncoding.EncodeToString(secretsKey),
		EntryValueBase64: base64.StdEncoding.EncodeToString(value),
	})
}

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	parsed, err := parse(raw)
	require.NoError(t, err)
	return parsed
}

func TestUnlockAndDescribe(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct password", map[string]string{
		"mnemonic/ETH/0x1234": wallettest.Mnemonic,
		"mnemonic/SOL/0x5678": wallettest.Mnemonic,
		"privateKey/0x9abc":   "not a phrase",
	}))

	got, err := parsed.Unlock("correct password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got, "the same phrase in two accounts is recovered once")
	assert.Equal(t, vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers: []vault.Layer{{
			Name: "secret",
			KDF: vault.KDF{
				Algorithm: vault.PBKDF2SHA256, Iterations: iterations, SaltBytes: 32, KeyBytes: 32,
				Params: vault.ParamsAssumed,
			},
			Cipher: vault.Cipher{Algorithm: vault.AES256GCM, NonceBytes: 12},
		}},
		Details: secretCounts{EncryptedSecrets: 3, MnemonicSecrets: 2},
	}, parsed.Describe())
}

func TestUnlockRejectsAWrongPassword(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic}))

	_, err := parsed.Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestUnlockRejectsAnInvalidMnemonic(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "pw", map[string]string{
		"mnemonic/ETH/0x1234": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
	}))

	_, err := parsed.Unlock("pw")

	require.ErrorIs(t, err, mnemonic.ErrNotFound)
}

func TestUnlockNeedsAMnemonicAccount(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "pw", map[string]string{"privateKey/0x9abc": "key"}))

	_, err := parsed.Unlock("pw")

	require.ErrorContains(t, err, "no mnemonic account")
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

// Only mnemonic accounts are decrypted, so another account in a shape this build does not know, as an imported key's
// may be, cannot block them; a malformed mnemonic account still fails the record.
func TestParseLeavesOutAMalformedAccountThatHoldsNoMnemonic(t *testing.T) {
	accounts := makeTestAccounts(t, "pw", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic})
	accounts["privateKey/0x9abc"] = map[string]any{"secret": "not base64", "salt": "not bytes"}

	parsed := parseTestVault(t, testEnvelopeOf(t, wrapTestSecrets(t, accounts)))

	got, err := parsed.Unlock("pw")
	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	assert.Equal(t, secretCounts{EncryptedSecrets: 2, MnemonicSecrets: 1}, parsed.Describe().Details)

	accounts["mnemonic/SOL/0x5678"] = map[string]any{"mnemonic": "not base64"}
	_, err = parse(testEnvelopeOf(t, wrapTestSecrets(t, accounts)))
	require.ErrorContains(t, err, `"mnemonic/SOL/0x5678"`)
}

func TestParseRejectsAnUnrelatedIndexedDBEntry(t *testing.T) {
	var stored envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "pw", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic}), &stored))
	stored.EntryKeyBase64 = base64.StdEncoding.EncodeToString(indexeddb.ArrayKey(indexeddb.StringKey("another-id")))

	_, err := parse(wallettest.JSON(t, stored))

	require.ErrorContains(t, err, "not secrets-id")
}

func TestExtractKeepsTheSecretsEntryAsStored(t *testing.T) {
	value := makeTestSecretsValue(t, "password", map[string]string{"mnemonic/ETH/0x1234": wallettest.Mnemonic})
	db := wallettest.OpenDB(t, map[string][]byte{string(secretsKey): value}, &opt.Options{Comparer: indexeddb.Comparer{}})

	vaults, skipped, err := Extract(db)

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	assert.Equal(t, base64.StdEncoding.EncodeToString(secretsKey), stored.EntryKeyBase64)
	assert.Equal(t, base64.StdEncoding.EncodeToString(value), stored.EntryValueBase64)
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	db := wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, &opt.Options{Comparer: indexeddb.Comparer{}})

	_, _, err := Extract(db)

	require.ErrorIs(t, err, vault.ErrNotFound)
}

// A secrets entry in a shape the parser rejects means the format changed, so it must not pass for a missing vault.
func TestExtractReportsAnUnrecognizedSecretsEntry(t *testing.T) {
	value := append(append([]byte{}, valuePropertyMarker...), 0xff, 0xff)
	db := wallettest.OpenDB(t, map[string][]byte{string(secretsKey): value}, &opt.Options{Comparer: indexeddb.Comparer{}})

	_, _, err := Extract(db)

	require.ErrorContains(t, err, "no supported secrets value")
	require.NotErrorIs(t, err, vault.ErrNotFound)
}
