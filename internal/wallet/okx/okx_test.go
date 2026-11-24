package okx

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

// testDevice is a made-up machine; no real one reports this CPU.
var testDevice = deviceContext{PlatformOS: "mac", ExtensionID: ExtensionID, CPUModel: "Test CPU"}

const testIterations = 1200

// makeTestController encrypts a one-keyring vault as OKX does: device-bound when used names factors in use.
func makeTestController(t *testing.T, password, hashName string, used []bool) json.RawMessage {
	t.Helper()
	factors := deviceFactors{Version: 1, Successful: used}
	if used != nil {
		suffix, err := devicePassword(factors, testDevice)
		require.NoError(t, err)
		password += suffix
	}
	newHash := map[string]func() hash.Hash{"SHA-256": sha256.New, "SHA-512": sha512.New}[hashName]
	key, err := pbkdf2.Key(newHash, password, wallettest.Salt, testIterations, 32)
	require.NoError(t, err)
	plaintext := wallettest.Keyrings(t, "HD Key Tree", wallettest.Mnemonic)
	vaultV2 := wallettest.JSON(t, map[string]any{
		"data": base64.StdEncoding.EncodeToString(wallettest.SealGCM(t, key, wallettest.IV, plaintext)),
		"iv":   base64.StdEncoding.EncodeToString(wallettest.IV),
		"salt": base64.StdEncoding.EncodeToString(wallettest.Salt),
		"keyMetadata": map[string]any{
			"algorithm": "PBKDF2",
			"params":    map[string]any{"hash": hashName, "iterations": testIterations, "randomPasswordParams": factors},
		},
	})
	return wallettest.JSON(t, map[string]any{"enableRandom": used != nil, "vaultV2": string(vaultV2)})
}

func makeTestEnvelope(t *testing.T, controller json.RawMessage, device deviceContext) json.RawMessage {
	t.Helper()
	return wallettest.JSON(t, envelope{StorageKey: "KeyringController", KeyringController: controller, DeviceContext: device})
}

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	parsed, err := parse(raw)
	require.NoError(t, err)
	return parsed
}

func TestUnlockADeviceBoundVault(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, makeTestController(t, "correct horse", "SHA-256", []bool{true, true, true}), testDevice))

	got, err := parsed.Unlock("correct horse")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	description := parsed.Describe()
	require.Len(t, description.Layers, 1)
	assert.Equal(t, vault.KDF{
		Algorithm: vault.PBKDF2SHA256, Iterations: testIterations, SaltBytes: len(wallettest.Salt), KeyBytes: 32,
		Params: vault.ParamsRecorded,
	}, description.Layers[0].KDF)
	assert.Equal(t, deviceBinding{
		DeviceBound: true, FactorVersion: 1, Factors: []string{"platform_os", "extension_id", "cpu_model"},
	}, description.Details)
}

func TestUnlockASHA512VaultWithoutDeviceBinding(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, makeTestController(t, "password", "SHA-512", nil), deviceContext{}))

	got, err := parsed.Unlock("password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	description := parsed.Describe()
	require.Len(t, description.Layers, 1)
	assert.Equal(t, vault.PBKDF2SHA512, description.Layers[0].KDF.Algorithm)
	assert.Equal(t, deviceBinding{}, description.Details)
}

func TestUnlockRejectsAWrongPassword(t *testing.T) {
	parsed := parseTestVault(t, makeTestEnvelope(t, makeTestController(t, "correct", "SHA-256", []bool{true, true, true}), testDevice))

	_, err := parsed.Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

// A device fact the vault needs but the bundle lacks makes every password fail, so it is an error, not a rejection.
func TestUnlockFailsWithoutARequiredDeviceFactor(t *testing.T) {
	device := testDevice
	device.CPUModel = ""
	parsed := parseTestVault(t, makeTestEnvelope(t, makeTestController(t, "password", "SHA-256", []bool{true, true, true}), device))

	_, err := parsed.Unlock("password")

	require.ErrorContains(t, err, "cpu_model is unavailable")
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestDevicePasswordIsEmptyWithoutAFactorInUse(t *testing.T) {
	for _, factors := range []deviceFactors{
		{Version: 0, Successful: []bool{true}},
		{Version: 1, Successful: []bool{false, false, false}},
	} {
		suffix, err := devicePassword(factors, testDevice)
		require.NoError(t, err)
		assert.Emptyf(t, suffix, "%+v must not append the SHA-256 of an empty string", factors)
	}
}

func TestParseRejectsUnsupportedKeyMetadata(t *testing.T) {
	controller := wallettest.JSON(t, map[string]any{
		"vaultV2": `{"data":"AAAAAAAAAAAAAAAAAAAAAAAA","iv":"AAAA","salt":"AAAA","keyMetadata":{"algorithm":"PBKDF2","params":{"hash":"MD5","iterations":1}}}`,
	})

	_, err := parse(makeTestEnvelope(t, controller, deviceContext{}))

	require.ErrorContains(t, err, "unsupported PBKDF2 hash")
}

func TestExtractFallsBackToTheBackupKeyring(t *testing.T) {
	controller := makeTestController(t, "password", "SHA-256", nil)
	db := wallettest.OpenDB(t, map[string][]byte{
		"KeyringController": []byte(`{"vaultV2":"not JSON"}`),
		"backupKeyring":     controller,
	}, nil)

	vaults, skipped, err := Extract(db)

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	var stored envelope
	require.NoError(t, json.Unmarshal(vaults[0], &stored))
	assert.Equal(t, "backupKeyring", stored.StorageKey)
	assert.JSONEq(t, string(controller), string(stored.KeyringController))
	assert.False(t, parseTestVault(t, vaults[0]).deviceBound)
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	_, _, err := Extract(wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, nil))

	require.ErrorIs(t, err, vault.ErrNotFound)
}

func TestExtractReportsAnUnrecognizedController(t *testing.T) {
	_, _, err := Extract(wallettest.OpenDB(t, map[string][]byte{"KeyringController": []byte(`{"vaultV2":null}`)}, nil))

	require.ErrorContains(t, err, "missing vaultV2")
	require.NotErrorIs(t, err, vault.ErrNotFound)
}
