package binance

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/crypto/pbkdf2"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestParseDecryptRecover(t *testing.T) {
	raw := makeTestVault(t, "correct password", 600000, testMnemonic)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	inspection := Inspect(parsed)
	if inspection.KDF != "pbkdf2-sha256" || inspection.Iterations != 600000 || inspection.Cipher != "aes-256-gcm" || inspection.IVBytes != 16 {
		t.Fatalf("unexpected inspection: %+v", inspection)
	}
	decrypted, err := Decrypt(parsed, "correct password")
	if err != nil {
		t.Fatal(err)
	}
	mnemonics, err := Recover(decrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mnemonics, []string{testMnemonic}) {
		t.Fatalf("unexpected mnemonics: %#v", mnemonics)
	}
}

func TestDecryptRejectsWrongPassword(t *testing.T) {
	parsed, err := Parse(makeTestVault(t, "correct", 10000, testMnemonic))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestRecoverSupportsNumericMnemonicAndRejectsNonHD(t *testing.T) {
	values := make([]int, len(testMnemonic))
	for i := range testMnemonic {
		values[i] = int(testMnemonic[i])
	}
	plaintext := mustMarshal(t, []map[string]any{
		{"type": "privateKey", "data": map[string]any{"mnemonic": testMnemonic}},
		{"type": "hd", "data": map[string]any{"mnemonic": values}},
	})
	mnemonics, err := Recover(DecryptedState{Plaintext: plaintext})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mnemonics, []string{testMnemonic}) {
		t.Fatalf("unexpected mnemonics: %#v", mnemonics)
	}
}

func TestRecoverRejectsInvalidMnemonic(t *testing.T) {
	plaintext := []byte(`[{"type":"hd","data":{"mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"}}]`)
	if _, err := Recover(DecryptedState{Plaintext: plaintext}); err == nil {
		t.Fatal("expected invalid mnemonic to fail")
	}
}

func TestExtractorReadsQuotedVaultWithoutModifyingLevelDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTestVault(t, "password", 10000, testMnemonic)
	quoted := mustMarshal(t, string(raw))
	if err := db.Put([]byte(StorageKey), quoted, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before := directoryBytes(t, dir)
	records, warnings, err := Extract(dir, "chrome", "Default")
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 || len(records) != 1 {
		t.Fatalf("records=%#v warnings=%#v", records, warnings)
	}
	if records[0].Wallet != Name || records[0].Format != Format {
		t.Fatalf("unexpected record: %+v", records[0])
	}
	if _, err := Parse(records[0].RawVault); err != nil {
		t.Fatal(err)
	}
	after := directoryBytes(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only extraction modified LevelDB files")
	}
}

func makeTestVault(t *testing.T, password string, iterations int, mnemonic string) json.RawMessage {
	t.Helper()
	plaintext, err := json.Marshal([]map[string]any{{
		"type": "hd", "walletId": "wallet-one",
		"data": map[string]any{"accountIds": []string{"wallet-one"}, "mnemonic": mnemonic},
	}})
	if err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef0123456789abcdef")
	iv := []byte("0123456789abcdef")
	key := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		t.Fatal(err)
	}
	vault := vaultJSON{
		Data: base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, plaintext, nil)),
		IV:   base64.StdEncoding.EncodeToString(iv), Salt: base64.StdEncoding.EncodeToString(salt),
		KeyMetadata: keyMetadata{Algorithm: "PBKDF2", Params: keyParams{Iterations: iterations}},
	}
	raw, err := json.Marshal(vault)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func directoryBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string][]byte)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		result[entry.Name()] = data
	}
	return result
}

func mustMarshal(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
