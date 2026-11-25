package trust

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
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
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct password"))

	got, err := parsed.Unlock("correct password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	description := parsed.Describe()
	assert.Equal(t, vault.AuthenticationPassword, description.Authentication)
	require.Len(t, description.Layers, 3)
	assert.Equal(t, vault.Layer{
		Name: "unlock_secret",
		KDF: vault.KDF{
			Algorithm: vault.PBKDF2SHA512, Iterations: defaultPasswordIterations, SaltBytes: 32, KeyBytes: 512,
			Params: vault.ParamsDefault,
		},
	}, description.Layers[0], "an entry without a count reports the default it fell back to")
	vaultLayer := description.Layers[1]
	assert.Equal(t, vault.KDF{
		Algorithm: vault.PBKDF2SHA256, Iterations: vaultIterations, SaltBytes: len(parsed.cipher.Salt), KeyBytes: 32,
		Params: vault.ParamsAssumed,
	}, vaultLayer.KDF)
	assert.Equal(t, vault.AES256GCM, vaultLayer.Cipher.Algorithm)
	assert.Equal(t, vault.Layer{
		Name: "stored_key:wallet-one",
		KDF: vault.KDF{
			Algorithm: vault.Scrypt, N: 1024, R: 8, P: 1, SaltBytes: 32, KeyBytes: 32, Params: vault.ParamsRecorded,
		},
		Cipher: vault.Cipher{Algorithm: vault.AES128CTR, NonceBytes: 16, DataBytes: len(wallettest.Mnemonic)},
	}, description.Layers[2])
	assert.Equal(t, walletDetails{
		WalletLists: 1, StoredKeys: []storedKeyInfo{{ID: "wallet-one", Type: "mnemonic"}},
	}, description.Details)
}

// A wrong password must read as a rejected candidate, or recovery would stop trying the rest of the list.
func TestUnlockRejectsAWrongPassword(t *testing.T) {
	_, err := parseTestVault(t, makeTestEnvelope(t, "correct")).Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

// Once the vault opened, a StoredKey whose MAC fails is corrupt, not a wrong password.
func TestUnlockReportsAStoredKeyMACFailureAsAnError(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, "correct"))
	parsed.storedKeys["wallet-one"].mac[0] ^= 1

	_, err := parsed.Unlock("correct")

	require.ErrorIs(t, err, errStoredKeyMAC)
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestUnlockRejectsAnInvalidMnemonic(t *testing.T) {
	invalid := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	_, err := parseTestVault(t, buildTestEnvelope(t, "pw", 0, 0, invalid)).Unlock("pw")

	require.ErrorIs(t, err, mnemonic.ErrNotFound)
}

// Trust Wallet records its own PBKDF2 iteration count and has raised it beyond the 20000 that 2.91.2 implied.
// Recovery must follow the stored count, not the historical default, and Describe must report what the entry says.
func TestPasswordIterationsFollowTheStoredCount(t *testing.T) {
	const recorded = 21000
	legacy := parseTestVault(t, makeTestEnvelope(t, "trust-password"))
	assert.Equal(t, defaultPasswordIterations, legacy.passwordIterations, "an entry without a count uses the default")

	parsed := parseTestVault(t, buildTestEnvelope(t, "trust-password", recorded, 0, wallettest.Mnemonic))

	assert.Equal(t, recorded, parsed.passwordIterations)
	unlockSecret := parsed.Describe().Layers[0].KDF
	assert.Equal(t, recorded, unlockSecret.Iterations)
	assert.Equal(t, vault.ParamsRecorded, unlockSecret.Params)
	_, err := parsed.Unlock("trust-password")
	require.NoError(t, err)
	_, err = parsed.Unlock("wrong-password")
	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

// recovery bounds how many iterations a candidate may cost; parse rejects only a count no wallet could write.
func TestParseRejectsANegativePasswordIterationCount(t *testing.T) {
	_, err := parse(buildTestEnvelope(t, "trust-password", -1, 0, wallettest.Mnemonic))

	require.ErrorContains(t, err, "negative")
}

// Trust Wallet raised the vault's PBKDF2 count but Wallet Core still encrypts StoredKeys under the
// 20000-iteration secret, so a single profile carries both. Recovery must fall back rather than reject.
func TestStoredKeyFallsBackToTheLegacyIterationSecret(t *testing.T) {
	const recorded = 21000
	parsed := parseTestVault(t, buildTestEnvelope(t, "trust-password", recorded, defaultPasswordIterations, wallettest.Mnemonic))

	got, err := parsed.Unlock("trust-password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	_, err = parsed.Unlock("wrong-password")
	require.ErrorIs(t, err, vault.ErrCandidateRejected, "the fallback must not turn a wrong password into a match")
}

// Trust Wallet 26.47.1 records the trust:vault PBKDF2 count, 900000, where earlier versions derived with a fixed
// 10000. The recorded count must drive the key; the test records a cheaper one to stay fast.
func TestVaultKeyFollowsTheRecordedIterationCount(t *testing.T) {
	const recorded = 2000
	var stored envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "trust-password"), &stored))
	unlockSecret := testUnlockSecret(t, "trust-password", testPasswordSalt, defaultPasswordIterations)
	plaintext := wallettest.JSON(t, vaultState{VaultID: "vault-one", WalletIDsKey: walletListPrefix + "vault-one"})
	stored.Entries[vaultKey] = wallettest.JSON(t, string(wallettest.KeyringVault(t, unlockSecret, plaintext, recorded)))
	parsed := parseTestVault(t, wallettest.JSON(t, stored))

	got, err := parsed.Unlock("trust-password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	vaultKDF := parsed.Describe().Layers[1].KDF
	assert.Equal(t, recorded, vaultKDF.Iterations)
	assert.Equal(t, vault.ParamsRecorded, vaultKDF.Params)
	_, err = parsed.Unlock("wrong-password")
	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestExtractCopiesEveryEntryRecoveryNeeds(t *testing.T) {
	vaults, skipped, err := Extract(openTestDB(t, nil))

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	assert.ElementsMatch(t, []string{passwordKDFKey, vaultKey, walletListPrefix + "vault-one", "wallet-one"}, keys(stored.Entries))
	got, err := parseTestVault(t, vaults[0]).Unlock("password")
	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
}

// A wallet list the parser cannot read is skipped, so the readable ones still recover.
func TestExtractSkipsAnUnreadableWalletList(t *testing.T) {
	vaults, skipped, err := Extract(openTestDB(t, map[string]json.RawMessage{walletListPrefix + "stale": json.RawMessage(`[]`)}))

	require.NoError(t, err)
	require.Len(t, vaults, 1)
	require.Len(t, skipped, 1)
	assert.ErrorContains(t, skipped[0], walletListPrefix+"stale")
}

func TestExtractPreservesThePasskeyBridgeForLaterRecovery(t *testing.T) {
	db := openTestDB(t, map[string]json.RawMessage{
		storeKey:        json.RawMessage(`["persist",1,{"settings":{"passkeyId":"credential-id"}}]`),
		passkeyVaultKey: json.RawMessage(`{"data":"encrypted"}`),
		passkeyKDFKey:   json.RawMessage(`{"salt":"00"}`),
	})

	vaults, skipped, err := Extract(db)

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	for _, key := range []string{passkeyVaultKey, passkeyKDFKey} {
		assert.Containsf(t, stored.Entries, key, "the vault did not preserve %s", key)
	}
	assert.NotContains(t, stored.Entries, storeKey, "the store is application state that recovery does not need")
	require.NotNil(t, stored.PasskeyActive)
	assert.True(t, *stored.PasskeyActive)
	parsed := parseTestVault(t, vaults[0])
	assert.Equal(t, vault.AuthenticationWebAuthnPlatform, parsed.authentication)
	_, err = parsed.Unlock("irrelevant")
	unsupported, ok := errors.AsType[*vault.UnsupportedAuthenticationError](err)
	require.True(t, ok, "passkey recovery must be reported as unsupported: %v", err)
	assert.Equal(t, vault.AuthenticationWebAuthnPlatform, unsupported.Method)
}

func TestParseRejectsAnActivePasskeyWithoutItsBridge(t *testing.T) {
	var stored envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "password"), &stored))
	stored.PasskeyActive = new(true)

	_, err := parse(wallettest.JSON(t, stored))

	require.ErrorContains(t, err, "missing the active passkey bridge")
}

func TestExtractIgnoresAStalePasskeyBridgeWhenTheStoreUsesAPassword(t *testing.T) {
	db := openTestDB(t, map[string]json.RawMessage{
		storeKey:        json.RawMessage(`["persist",1,{"settings":{"passkeyId":null}}]`),
		passkeyVaultKey: json.RawMessage(`{"data":"stale"}`),
		passkeyKDFKey:   json.RawMessage(`{"salt":"00"}`),
	})

	vaults, _, err := Extract(db)

	require.NoError(t, err)
	require.Len(t, vaults, 1)
	parsed := parseTestVault(t, vaults[0])
	assert.Equal(t, vault.AuthenticationPassword, parsed.authentication)
	_, err = parsed.Unlock("password")
	require.NoError(t, err, "a stale passkey bridge must not disable password recovery")
}

// A StoredKey keeps only what recovery reads: its account list names every address the wallet derived.
func TestExtractKeepsOnlyTheStoredKeyFieldsRecoveryReads(t *testing.T) {
	var built envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "password"), &built))
	var storedKey map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(built.Entries["wallet-one"], &storedKey))
	storedKey["activeAccounts"] = json.RawMessage(`[{"address":"0x0000000000000000000000000000000000000001","coin":60}]`)
	storedKey["name"] = json.RawMessage(`"Main wallet"`)

	vaults, _, err := Extract(openTestDB(t, map[string]json.RawMessage{"wallet-one": wallettest.JSON(t, storedKey)}))

	require.NoError(t, err)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	var kept map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(stored.Entries["wallet-one"], &kept))
	assert.ElementsMatch(t, []string{"id", "type", "crypto"}, keys(kept))
	got, err := parseTestVault(t, vaults[0]).Unlock("password")
	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
}

// The store is read only for its passkey setting, so a store that does not parse leaves that fact out instead of
// failing the vault.
func TestExtractLeavesAnUnreadableStoreOut(t *testing.T) {
	vaults, _, err := Extract(openTestDB(t, map[string]json.RawMessage{storeKey: json.RawMessage(`"not a persisted store"`)}))

	require.NoError(t, err)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	assert.Nil(t, stored.PasskeyActive)
	assert.NotContains(t, stored.Entries, storeKey)
	_, err = parseTestVault(t, vaults[0]).Unlock("password")
	require.NoError(t, err)
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	_, _, err := Extract(wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, nil))

	require.ErrorIs(t, err, vault.ErrNotFound)
}

func keys(entries map[string]json.RawMessage) []string {
	out := make([]string, 0, len(entries))
	for key := range entries {
		out = append(out, key)
	}
	return out
}

// openTestDB holds a password-protected test wallet's entries, plus extra ones.
func openTestDB(t *testing.T, extra map[string]json.RawMessage) *leveldb.DB {
	t.Helper()
	var stored envelope
	require.NoError(t, json.Unmarshal(makeTestEnvelope(t, "password"), &stored))
	entries := make(map[string][]byte, len(stored.Entries)+len(extra))
	for key, value := range stored.Entries {
		entries[key] = value
	}
	for key, value := range extra {
		entries[key] = value
	}
	return wallettest.OpenDB(t, entries, nil)
}

var testPasswordSalt = []byte("0123456789abcdef0123456789abcdef")

func makeTestEnvelope(t *testing.T, password string) json.RawMessage {
	t.Helper()
	return buildTestEnvelope(t, password, 0, 0, wallettest.Mnemonic)
}

// buildTestEnvelope records iterations, writing none for 0 as Trust Wallet 2.91.2 did. storedKeyIterations of 0
// encrypts the StoredKey under the vault's secret; any other value models Trust raising only the vault's count.
func buildTestEnvelope(t *testing.T, password string, iterations, storedKeyIterations int, phrase string) json.RawMessage {
	t.Helper()
	// A negative count is recorded verbatim but never derived with, since parse rejects it first.
	derivationIterations := iterations
	if derivationIterations <= 0 {
		derivationIterations = defaultPasswordIterations
	}
	unlockSecret := testUnlockSecret(t, password, testPasswordSalt, derivationIterations)
	storedKeySecret := unlockSecret
	if storedKeyIterations > 0 {
		storedKeySecret = testUnlockSecret(t, password, testPasswordSalt, storedKeyIterations)
	}

	vaultID := "vault-one"
	vaultSalt := []byte("abcdef0123456789abcdef0123456789")
	vaultIV := []byte("0123456789abcdef")
	vaultKeyBytes, err := pbkdf2.Key(sha256.New, unlockSecret, vaultSalt, vaultIterations, 32)
	require.NoError(t, err)
	vaultPlaintext := wallettest.JSON(t, vaultState{VaultID: vaultID, WalletIDsKey: walletListPrefix + vaultID})
	vaultRaw := wallettest.JSON(t, map[string]string{
		"data": base64.StdEncoding.EncodeToString(wallettest.SealGCM(t, vaultKeyBytes, vaultIV, vaultPlaintext)),
		"iv":   base64.StdEncoding.EncodeToString(vaultIV),
		"salt": base64.StdEncoding.EncodeToString(vaultSalt),
	})
	passwordRaw := wallettest.JSON(t, passwordKDFJSON{Salt: "0x" + hex.EncodeToString(testPasswordSalt), Iterations: iterations})

	return wallettest.JSON(t, envelope{Entries: map[string]json.RawMessage{
		passwordKDFKey:             wallettest.JSON(t, string(passwordRaw)),
		vaultKey:                   wallettest.JSON(t, string(vaultRaw)),
		walletListPrefix + vaultID: wallettest.JSON(t, []string{"wallet-one"}),
		"wallet-one":               wallettest.JSON(t, makeTestStoredKey(t, "wallet-one", storedKeySecret, phrase)),
	}})
}

func testUnlockSecret(t *testing.T, password string, salt []byte, iterations int) string {
	t.Helper()
	secret, err := deriveUnlockSecret(password, salt, iterations)
	require.NoError(t, err)
	return secret
}

// makeTestStoredKey encrypts phrase as Wallet Core does, with a cheap scrypt cost to keep the tests fast.
func makeTestStoredKey(t *testing.T, id, password, phrase string) storedKeyJSON {
	t.Helper()
	const n, r, p = 1024, 8, 1 //nolint:varnamelen // n, r, and p are scrypt's own parameter names
	salt := []byte("stored-key-salt-0123456789abcdef")
	iv := []byte("abcdef0123456789")
	derived, err := scrypt.Key([]byte(password), salt, n, r, p, 32)
	require.NoError(t, err)
	block, err := aes.NewCipher(derived[:16])
	require.NoError(t, err)
	ciphertext := make([]byte, len(phrase))
	cipher.NewCTR(block, iv).XORKeyStream(ciphertext, []byte(phrase))
	mac := sha3.NewLegacyKeccak256()
	mac.Write(derived[16:])
	mac.Write(ciphertext)

	key := storedKeyJSON{ID: id, Type: "mnemonic"}
	key.Crypto.Cipher = "aes-128-ctr"
	key.Crypto.Ciphertext = hex.EncodeToString(ciphertext)
	key.Crypto.CipherParams.IV = hex.EncodeToString(iv)
	key.Crypto.KDF = "scrypt"
	key.Crypto.KDFParams.DKLen = 32
	key.Crypto.KDFParams.N = n
	key.Crypto.KDFParams.R = r
	key.Crypto.KDFParams.P = p
	key.Crypto.KDFParams.Salt = hex.EncodeToString(salt)
	key.Crypto.MAC = hex.EncodeToString(mac.Sum(nil))
	return key
}
