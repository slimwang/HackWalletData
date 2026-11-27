package wallettest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

//nolint:dupword // a BIP-39 test vector repeats its words by design.
const Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

var (
	Salt = []byte("0123456789abcdef0123456789abcdef")
	IV   = []byte("0123456789abcdef")
)

func OpenDB(t testing.TB, entries map[string][]byte, options *opt.Options) *leveldb.DB {
	t.Helper()
	db, err := leveldb.OpenFile(t.TempDir(), options)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	for key, value := range entries {
		require.NoError(t, db.Put([]byte(key), value, nil))
	}
	return db
}

func JSON(t testing.TB, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func Keyrings(t testing.TB, keyringType string, mnemonic any) []byte {
	t.Helper()
	return JSON(t, []map[string]any{{"type": keyringType, "data": map[string]any{"mnemonic": mnemonic}}})
}

func ByteArray(phrase string) []int {
	values := make([]int, len(phrase))
	for i := range len(phrase) {
		values[i] = int(phrase[i])
	}
	return values
}

func KeyringVault(t testing.TB, password string, plaintext []byte, iterations int) json.RawMessage {
	t.Helper()
	key, err := pbkdf2.Key(sha256.New, password, Salt, iterations, 32)
	require.NoError(t, err)
	return JSON(t, map[string]any{
		//nolint:gosec // G407: a fixed IV keeps synthetic test vaults reproducible; nothing real is encrypted.
		"data":        base64.StdEncoding.EncodeToString(SealGCM(t, key, IV, plaintext)),
		"iv":          base64.StdEncoding.EncodeToString(IV),
		"salt":        base64.StdEncoding.EncodeToString(Salt),
		"keyMetadata": map[string]any{"algorithm": "PBKDF2", "params": map[string]any{"iterations": iterations}},
	})
}

func SealGCM(t testing.TB, key, iv, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	require.NoError(t, err)
	return gcm.Seal(nil, iv, plaintext, nil)
}
