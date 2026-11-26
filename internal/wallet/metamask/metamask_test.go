package metamask

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallettest"
)

func makeTestVault(t *testing.T, password string, phrase any, iterations int) json.RawMessage {
	t.Helper()
	return wallettest.KeyringVault(t, password, wallettest.Keyrings(t, "HD Key Tree", phrase), iterations)
}

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	parsed, err := parse(raw)
	require.NoError(t, err)
	return parsed
}

func TestUnlock(t *testing.T) {
	for name, phrase := range map[string]any{
		"text":       wallettest.Mnemonic,
		"byte array": wallettest.ByteArray(wallettest.Mnemonic),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseTestVault(t, makeTestVault(t, "correct horse", phrase, 1000)).Unlock("correct horse")

			require.NoError(t, err)
			assert.Equal(t, []string{wallettest.Mnemonic}, got)
		})
	}
}

// A wrong password must read as a rejected candidate, or recovery would stop trying the rest of the list.
func TestUnlockRejectsAWrongPassword(t *testing.T) {
	_, err := parseTestVault(t, makeTestVault(t, "correct", wallettest.Mnemonic, 1000)).Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestUnlockRejectsAnInvalidMnemonic(t *testing.T) {
	_, err := parseTestVault(t, makeTestVault(t, "password", "not a valid mnemonic", 1000)).Unlock("password")

	require.ErrorIs(t, err, mnemonic.ErrNotFound)
}

func TestDescribe(t *testing.T) {
	plaintext := wallettest.Keyrings(t, "HD Key Tree", wallettest.Mnemonic)
	parsed := parseTestVault(t, wallettest.KeyringVault(t, "password", plaintext, 600000))

	assert.Equal(t, vault.Description{
		Authentication: vault.AuthenticationPassword,
		Layers: []vault.Layer{{
			Name: "vault",
			KDF: vault.KDF{
				Algorithm: vault.PBKDF2SHA256, Iterations: 600000, SaltBytes: len(wallettest.Salt), KeyBytes: 32,
				Params: vault.ParamsRecorded,
			},
			Cipher: vault.Cipher{Algorithm: vault.AES256GCM, NonceBytes: len(wallettest.IV), DataBytes: len(plaintext) + 16},
		}},
	}, parsed.Describe())
}

// Vaults written before MetaMask recorded key metadata were derived with legacyIterations.
func TestParseFallsBackToLegacyIterations(t *testing.T) {
	var fields map[string]any
	require.NoError(t, json.Unmarshal(makeTestVault(t, "password", wallettest.Mnemonic, legacyIterations), &fields))
	delete(fields, "keyMetadata")

	parsed := parseTestVault(t, wallettest.JSON(t, fields))

	assert.Equal(t, legacyIterations, parsed.cipher.Iterations)
	assert.Equal(t, vault.ParamsDefault, parsed.Describe().Layers[0].KDF.Params, "a fallback is not reported as recorded")
	got, err := parsed.Unlock("password")
	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
}

// A key derivation MetaMask may adopt later is named, instead of being tried as PBKDF2 and read as a wrong password.
func TestParseRejectsAnUnsupportedKDFAlgorithm(t *testing.T) {
	var fields map[string]any
	require.NoError(t, json.Unmarshal(makeTestVault(t, "password", wallettest.Mnemonic, 1000), &fields))
	fields["keyMetadata"] = map[string]any{"algorithm": "argon2id", "params": map[string]any{"iterations": 1000}}

	_, err := parse(wallettest.JSON(t, fields))

	require.EqualError(t, err, `unsupported KDF algorithm "argon2id"`)
}

func TestExtract(t *testing.T) {
	raw := makeTestVault(t, "password", wallettest.Mnemonic, 1000)
	controller := wallettest.JSON(t, map[string]string{"vault": string(raw)})
	aggregated := wallettest.JSON(t, map[string]any{
		"KeyringController":     map[string]any{"vault": string(raw)},
		"PreferencesController": map[string]any{"selectedAddress": "0x0"},
	})
	for name, testCase := range map[string]struct {
		entries map[string][]byte
		want    int
	}{
		"own entry":        {map[string][]byte{"KeyringController": controller}, 1},
		"aggregated state": {map[string][]byte{"data": aggregated}, 1},
		"both":             {map[string][]byte{"KeyringController": controller, "data": aggregated}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			vaults, skipped, err := Extract(wallettest.OpenDB(t, testCase.entries, nil))

			require.NoError(t, err)
			assert.Empty(t, skipped)
			require.Len(t, vaults, testCase.want, "the same vault under two keys is dropped later, by record ID")
			for _, parsedVault := range vaults {
				assert.JSONEq(t, string(raw), string(parsedVault))
			}
		})
	}
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	for name, entries := range map[string]map[string][]byte{
		"no state":   {"unrelated": []byte("{}")},
		"null vault": {"KeyringController": []byte(`{"vault":null}`)},
	} {
		_, _, err := Extract(wallettest.OpenDB(t, entries, nil))
		require.ErrorIsf(t, err, vault.ErrNotFound, name)
	}
}

// A vault in a shape the parser does not know is a format change, which must not pass for a missing vault.
func TestExtractReportsAnUnrecognizedVault(t *testing.T) {
	entries := map[string][]byte{"KeyringController": []byte(`{"vault":"{\"cipher\":\"x\"}"}`)}

	_, _, err := Extract(wallettest.OpenDB(t, entries, nil))

	require.Error(t, err)
	require.NotErrorIs(t, err, vault.ErrNotFound)
}

// Newer MetaMask keeps the controller in both entries, so one it cannot read must not hide the other's vault.
func TestExtractReadsAVaultBesideAnUnreadableEntry(t *testing.T) {
	raw := makeTestVault(t, "password", wallettest.Mnemonic, 1000)
	db := wallettest.OpenDB(t, map[string][]byte{
		"KeyringController": wallettest.JSON(t, map[string]string{"vault": string(raw)}),
		"data":              []byte(`"not an object"`),
	}, nil)

	vaults, _, err := Extract(db)

	require.NoError(t, err)
	require.Len(t, vaults, 1)
}

func TestExtractReportsAnUnreadableController(t *testing.T) {
	_, _, err := Extract(wallettest.OpenDB(t, map[string][]byte{"KeyringController": []byte(`["not", "an", "object"]`)}, nil))

	require.ErrorContains(t, err, "parse KeyringController")
	require.NotErrorIs(t, err, vault.ErrNotFound)
}
