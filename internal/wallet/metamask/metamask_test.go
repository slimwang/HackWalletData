package metamask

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

func TestParseDecryptRecoverStringMnemonic(t *testing.T) {
	raw := makeTestVault(t, "correct horse", testMnemonic, 600000)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect(parsed); got.Iterations != 600000 || got.KDF != "pbkdf2-sha256" {
		t.Fatalf("unexpected inspection: %+v", got)
	}
	state, err := Decrypt(parsed, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	mnemonics, err := Recover(state)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mnemonics, []string{testMnemonic}) {
		t.Fatalf("unexpected mnemonic: %#v", mnemonics)
	}
}

func TestDecryptRejectsWrongPassword(t *testing.T) {
	parsed, err := Parse(makeTestVault(t, "correct", testMnemonic, 10000))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestRecoverByteArrayMnemonic(t *testing.T) {
	bytesValue := make([]int, len(testMnemonic))
	for i, value := range []byte(testMnemonic) {
		bytesValue[i] = int(value)
	}
	parsed, err := Parse(makeTestVault(t, "password", bytesValue, 12000))
	if err != nil {
		t.Fatal(err)
	}
	state, err := Decrypt(parsed, "password")
	if err != nil {
		t.Fatal(err)
	}
	mnemonics, err := Recover(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(mnemonics) != 1 || mnemonics[0] != testMnemonic {
		t.Fatalf("unexpected mnemonics: %#v", mnemonics)
	}
}

func TestRecoverRejectsInvalidBIP39(t *testing.T) {
	parsed, err := Parse(makeTestVault(t, "password", "not a valid mnemonic", 10000))
	if err != nil {
		t.Fatal(err)
	}
	state, err := Decrypt(parsed, "password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Recover(state); err == nil {
		t.Fatal("expected invalid mnemonic to be rejected")
	}
}

func TestExtractorDoesNotModifyCopiedLevelDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTestVault(t, "password", testMnemonic, 10000)
	outer := mustMarshal(t, map[string]string{"vault": string(raw)})
	if err := db.Put([]byte("KeyringController"), outer, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before := directoryBytes(t, dir)
	records, _, err := Extract(dir, "chrome", "Default")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Wallet != Name {
		t.Fatalf("unexpected records: %#v", records)
	}
	after := directoryBytes(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only extraction modified LevelDB files")
	}
}

func TestExtractorSupportsAggregatedExtensionState(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTestVault(t, "password", testMnemonic, 600000)
	state, err := json.Marshal(map[string]any{
		"KeyringController":     map[string]any{"vault": string(raw)},
		"PreferencesController": map[string]any{"selectedAddress": "0x0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte("data"), state, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	records, _, err := Extract(dir, "chrome", "Default")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one record, got %d", len(records))
	}
	parsed, err := Parse(records[0].RawVault)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Iterations != 600000 {
		t.Fatalf("unexpected iteration count: %d", parsed.Iterations)
	}
}

func makeTestVault(t *testing.T, password string, mnemonic any, iterations int) json.RawMessage {
	t.Helper()
	plaintext, err := json.Marshal([]map[string]any{{
		"type": "HD Key Tree",
		"data": map[string]any{"mnemonic": mnemonic},
	}})
	if err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef0123456789abcdef")
	iv := []byte("0123456789ab")
	key := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	data := gcm.Seal(nil, iv, plaintext, nil)
	vault := map[string]any{
		"data": base64.StdEncoding.EncodeToString(data),
		"iv":   base64.StdEncoding.EncodeToString(iv),
		"salt": base64.StdEncoding.EncodeToString(salt),
		"keyMetadata": map[string]any{
			"algorithm": "PBKDF2",
			"params":    map[string]any{"iterations": iterations},
		},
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
