package passworder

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

func TestParseReadsKeyMetadata(t *testing.T) {
	raw := sealVault(t, []byte("[]"), sha512.New, 1000, keyMetadata("sha-512", 1000))

	got, err := Parse(raw)

	require.NoError(t, err)
	assert.Equal(t, "PBKDF2", got.Algorithm)
	assert.Equal(t, "SHA-512", got.Hash)
	assert.Equal(t, 1000, got.Iterations)
	assert.Len(t, got.IV, 16)
	assert.Len(t, got.Salt, 32)
}

func TestParseWithoutKeyMetadata(t *testing.T) {
	got, err := Parse(sealVault(t, []byte("[]"), sha256.New, 1000, nil))

	require.NoError(t, err)
	assert.Empty(t, got.Algorithm)
	assert.Empty(t, got.Hash)
	assert.Zero(t, got.Iterations)
}

func TestParseRejectsMalformedVaults(t *testing.T) {
	for name, raw := range map[string]string{
		"not JSON":       `{`,
		"missing salt":   `{"data":"AAAAAAAAAAAAAAAAAAAAAAAA","iv":"AAAA"}`,
		"bad base64":     `{"data":"!!!","iv":"AAAA","salt":"AAAA"}`,
		"too short data": `{"data":"AAAA","iv":"AAAA","salt":"AAAA"}`,
	} {
		_, err := Parse([]byte(raw))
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
			sealed, err := Parse(sealVault(t, []byte(`"plaintext"`), testCase.newHash, iterations, testCase.metadata))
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
	sealed, err := Parse(sealVault(t, []byte("[]"), sha256.New, 1000, keyMetadata("", 1000)))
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

func TestLayerReportsTheRecordedHash(t *testing.T) {
	for hashName, want := range map[string]vault.KDFAlgorithm{
		"":        vault.PBKDF2SHA256,
		"SHA-256": vault.PBKDF2SHA256,
		"SHA-512": vault.PBKDF2SHA512,
		"SHA-1":   "pbkdf2-sha1",
	} {
		sealed := Vault{Data: make([]byte, 40), IV: make([]byte, 16), Salt: make([]byte, 32), Hash: hashName, Iterations: 7}

		layer := sealed.Layer("vault", vault.ParamsRecorded)

		assert.Equal(t, vault.Layer{
			Name: "vault",
			KDF: vault.KDF{
				Algorithm: want, Iterations: 7, SaltBytes: 32, KeyBytes: 32, Params: vault.ParamsRecorded,
			},
			Cipher: vault.Cipher{Algorithm: vault.AES256GCM, NonceBytes: 16, DataBytes: 40},
		}, layer, "hash %q", hashName)
	}
}
