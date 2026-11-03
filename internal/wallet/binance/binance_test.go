package binance

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

func makeTestVault(t *testing.T, password string, iterations int) json.RawMessage {
	t.Helper()
	plaintext := wallettest.JSON(t, []map[string]any{{
		"type": "hd", "walletId": "wallet-one",
		"data": map[string]any{"accountIds": []string{"wallet-one"}, "mnemonic": wallettest.Mnemonic},
	}})
	return wallettest.KeyringVault(t, password, plaintext, iterations)
}

func parseTestVault(t *testing.T, raw json.RawMessage) parsedVault {
	t.Helper()
	v, err := parse(raw)
	require.NoError(t, err)
	return v
}

func TestUnlockAndInspect(t *testing.T) {
	v := parseTestVault(t, makeTestVault(t, "correct password", 600000))

	got, err := v.Unlock("correct password")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
	details, ok := v.Inspect().(inspection)
	require.True(t, ok)
	assert.Equal(t, "pbkdf2-sha256", details.KDF)
	assert.Equal(t, 600000, details.Iterations)
	assert.Equal(t, len(wallettest.Salt), details.SaltBytes)
	assert.Equal(t, len(wallettest.IV), details.IVBytes)
	assert.Equal(t, 16, details.AuthenticatorBytes)
}

func TestUnlockRejectsAWrongPassword(t *testing.T) {
	_, err := parseTestVault(t, makeTestVault(t, "correct", 1000)).Unlock("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

// Only hd keyrings hold Binance's mnemonic; one stored as a byte array is read the same as text.
func TestUnlockReadsOnlyHDKeyrings(t *testing.T) {
	plaintext := wallettest.JSON(t, []map[string]any{
		{"type": "privateKey", "data": map[string]any{"mnemonic": "legal winner thank year wave sausage worth useful legal winner thank yellow"}},
		{"type": "hd", "data": map[string]any{"mnemonic": wallettest.ByteArray(wallettest.Mnemonic)}},
	})
	v := parseTestVault(t, wallettest.KeyringVault(t, "pw", plaintext, 1000))

	got, err := v.Unlock("pw")

	require.NoError(t, err)
	assert.Equal(t, []string{wallettest.Mnemonic}, got)
}

func TestUnlockRejectsAnInvalidMnemonic(t *testing.T) {
	plaintext := wallettest.Keyrings(t, "hd", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon")

	_, err := parseTestVault(t, wallettest.KeyringVault(t, "pw", plaintext, 1000)).Unlock("pw")

	require.ErrorIs(t, err, mnemonic.ErrNone)
}

func TestParseRequiresPBKDF2Metadata(t *testing.T) {
	var fields map[string]any
	require.NoError(t, json.Unmarshal(makeTestVault(t, "pw", 1000), &fields))
	for name, metadata := range map[string]any{
		"no metadata":   nil,
		"other KDF":     map[string]any{"algorithm": "scrypt", "params": map[string]any{"iterations": 1000}},
		"no iterations": map[string]any{"algorithm": "PBKDF2", "params": map[string]any{}},
	} {
		fields["keyMetadata"] = metadata
		_, err := parse(wallettest.JSON(t, fields))
		assert.Errorf(t, err, name)
	}
}

func TestExtractReadsAQuotedVault(t *testing.T) {
	raw := makeTestVault(t, "password", 1000)
	db := wallettest.OpenDB(t, map[string][]byte{storageKey: wallettest.JSON(t, string(raw))}, nil)

	vaults, skipped, err := Wallet{}.Extract(db)

	require.NoError(t, err)
	assert.Empty(t, skipped)
	require.Len(t, vaults, 1)
	assert.JSONEq(t, string(raw), string(vaults[0]))
}

// Storage the extension wrote before any wallet existed reads as no vault, which archive reports as absent.
func TestExtractReportsStorageWithoutVault(t *testing.T) {
	_, _, err := Wallet{}.Extract(wallettest.OpenDB(t, map[string][]byte{"unrelated": []byte("{}")}, nil))

	require.ErrorIs(t, err, vault.ErrNone)
}

func TestExtractReportsAnUnreadableVault(t *testing.T) {
	_, _, err := Wallet{}.Extract(wallettest.OpenDB(t, map[string][]byte{storageKey: []byte(`"not JSON inside"`)}, nil))

	require.Error(t, err)
	require.NotErrorIs(t, err, vault.ErrNone)
}

func TestWalletIdentity(t *testing.T) {
	assert.Equal(t, Name, Wallet{}.Name())
	assert.Equal(t, ExtensionID, Wallet{}.ExtensionID())
	assert.Equal(t, Format, Wallet{}.Format())
	assert.Equal(t, vault.LocalExtensionSettings, Wallet{}.Storage())
}
