package keyring

import (
	"crypto/aes"
	"crypto/cipher"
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
)

const testPassword = "pw"

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// sealVault encrypts plaintext as browser-passworder does, under a fixed salt and IV: synthetic test data only.
func sealVault(t *testing.T, plaintext []byte, newHash func() hash.Hash, iterations int, keyMetadata any) []byte {
	t.Helper()
	salt := []byte("0123456789abcdef0123456789abcdef")
	iv := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(newHash, testPassword, salt, iterations, 32)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	require.NoError(t, err)
	fields := map[string]any{
		"data":        base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, plaintext, nil)),
		"iv":          base64.RawStdEncoding.EncodeToString(iv), // unpadded, as some extensions write it
		"salt":        base64.StdEncoding.EncodeToString(salt),
		"keyMetadata": keyMetadata,
	}
	raw, err := json.Marshal(fields)
	require.NoError(t, err)
	return raw
}

func keyMetadata(hashName string, iterations int) map[string]any {
	return map[string]any{"algorithm": "PBKDF2", "params": map[string]any{"hash": hashName, "iterations": iterations}}
}

func TestParseVaultReadsKeyMetadata(t *testing.T) {
	raw := sealVault(t, []byte("[]"), sha512.New, 1000, keyMetadata("sha-512", 1000))

	got, err := ParseVault(raw)

	require.NoError(t, err)
	assert.Equal(t, "PBKDF2", got.Algorithm)
	assert.Equal(t, "SHA-512", got.Hash)
	assert.Equal(t, 1000, got.Iterations)
	assert.Len(t, got.IV, 16)
	assert.Len(t, got.Salt, 32)
}

func TestParseVaultWithoutKeyMetadata(t *testing.T) {
	got, err := ParseVault(sealVault(t, []byte("[]"), sha256.New, 1000, nil))

	require.NoError(t, err)
	assert.Empty(t, got.Algorithm)
	assert.Empty(t, got.Hash)
	assert.Zero(t, got.Iterations)
}

func TestParseVaultRejectsMalformedVaults(t *testing.T) {
	for name, raw := range map[string]string{
		"not JSON":       `{`,
		"missing salt":   `{"data":"AAAAAAAAAAAAAAAAAAAAAAAA","iv":"AAAA"}`,
		"bad base64":     `{"data":"!!!","iv":"AAAA","salt":"AAAA"}`,
		"too short data": `{"data":"AAAA","iv":"AAAA","salt":"AAAA"}`,
	} {
		_, err := ParseVault([]byte(raw))
		assert.Errorf(t, err, name)
	}
}

func TestOpenDecryptsWithTheRecordedHash(t *testing.T) {
	for name, testCase := range map[string]struct {
		newHash  func() hash.Hash
		metadata any
	}{
		"SHA-256 by default": {sha256.New, nil},
		"SHA-512 recorded":   {sha512.New, keyMetadata("SHA-512", 2000)},
	} {
		t.Run(name, func(t *testing.T) {
			iterations := 1000
			if testCase.metadata != nil {
				iterations = 2000
			}
			sealed, err := ParseVault(sealVault(t, []byte(`"plaintext"`), testCase.newHash, iterations, testCase.metadata))
			require.NoError(t, err)
			sealed.Iterations = iterations

			plaintext, err := sealed.Open(testPassword)

			require.NoError(t, err)
			assert.JSONEq(t, `"plaintext"`, string(plaintext))
		})
	}
}

// A wrong password must read as a rejected candidate, or recovery would stop trying the rest of the list.
func TestOpenRejectsAWrongPassword(t *testing.T) {
	sealed, err := ParseVault(sealVault(t, []byte("[]"), sha256.New, 1000, keyMetadata("", 1000)))
	require.NoError(t, err)

	_, err = sealed.Open("wrong")

	require.ErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestOpenRejectsAnUnknownHash(t *testing.T) {
	sealed := Vault{Hash: "MD5", Iterations: 1}

	_, err := sealed.Open(testPassword)

	require.ErrorContains(t, err, "unsupported PBKDF2 hash")
	require.NotErrorIs(t, err, vault.ErrCandidateRejected)
}

func TestMnemonicsDecodesTextAndByteArrays(t *testing.T) {
	byteArray := make([]int, len(testMnemonic))
	for i, value := range []byte(testMnemonic) {
		byteArray[i] = int(value)
	}
	plaintext, err := json.Marshal([]map[string]any{
		{"type": "HD Key Tree", "data": map[string]any{"mnemonic": testMnemonic}},
		{"type": "Simple Key Pair", "data": map[string]any{}},
		{"type": "hd", "data": map[string]any{"mnemonic": byteArray}},
		{"type": "hd", "data": map[string]any{"mnemonic": []int{300}}},
	})
	require.NoError(t, err)

	every, err := Mnemonics(plaintext, "")
	require.NoError(t, err)
	assert.Equal(t, []string{testMnemonic, testMnemonic}, every, "keyrings without a mnemonic, or with bytes out of range, are skipped")

	hdOnly, err := Mnemonics(plaintext, "hd")
	require.NoError(t, err)
	assert.Equal(t, []string{testMnemonic}, hdOnly)
}

func TestMnemonicsRejectsAPlaintextThatIsNotKeyrings(t *testing.T) {
	_, err := Mnemonics([]byte(`{"vaultId":"x"}`), "")
	require.Error(t, err)
}

func TestUnquote(t *testing.T) {
	for _, testCase := range []struct {
		name, value, want string
	}{
		{"object", `{"data":"x"}`, `{"data":"x"}`},
		{"JSON-encoded string", `"{\"data\":\"x\"}"`, `{"data":"x"}`},
		{"null", `null`, `null`},
	} {
		got, err := Unquote([]byte(testCase.value))
		require.NoErrorf(t, err, testCase.name)
		assert.Equalf(t, testCase.want, string(got), testCase.name)
	}
	for _, value := range []string{``, `{`, `"not JSON inside"`, `""`} {
		_, err := Unquote([]byte(value))
		assert.Errorf(t, err, "%q", value)
	}
}
