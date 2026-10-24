package coinbase

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"golang.org/x/crypto/pbkdf2"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestParseDecryptRecover(t *testing.T) {
	raw := makeTestEnvelope(t, "correct password", map[string]string{
		"mnemonic/ETH/0x1234": testMnemonic,
		"mnemonic/SOL/0x5678": testMnemonic,
	})
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	inspection := Inspect(parsed)
	if inspection.KDF != "pbkdf2-sha256" || inspection.Iterations != Iterations ||
		inspection.Cipher != "aes-256-gcm" || inspection.MnemonicAccounts != 2 {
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
	parsed, err := Parse(makeTestEnvelope(t, "correct", map[string]string{
		"mnemonic/ETH/0x1234": testMnemonic,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestRecoverRejectsInvalidMnemonic(t *testing.T) {
	state := DecryptedState{Secrets: map[string]string{
		"mnemonic/ETH/0x1234": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
	}}
	if _, err := Recover(state); err == nil {
		t.Fatal("expected invalid mnemonic to fail")
	}
}

func TestExtractorReadsIDBComparatorWithoutModifyingDatabase(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, &opt.Options{Comparer: indexedDBComparer{}})
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTestEnvelope(t, "password", map[string]string{
		"mnemonic/ETH/0x1234": testMnemonic,
	})
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(envelope.RecordKeyBase64)
	value, _ := base64.StdEncoding.DecodeString(envelope.RecordValueBase64)
	if err := db.Put(key, value, nil); err != nil {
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
	if !reflect.DeepEqual(records[0].RawVault, raw) {
		t.Fatalf("raw IndexedDB envelope changed:\n got %s\nwant %s", records[0].RawVault, raw)
	}
	after := directoryBytes(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only extraction modified IndexedDB files")
	}
}

func TestParseRejectsUnrelatedIndexedDBRecord(t *testing.T) {
	raw := makeTestEnvelope(t, "password", map[string]string{
		"mnemonic/ETH/0x1234": testMnemonic,
	})
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.RecordKeyBase64 = base64.StdEncoding.EncodeToString(utf16BE("another-id"))
	modified := mustMarshal(t, envelope)
	if _, err := Parse(modified); err == nil {
		t.Fatal("expected an unrelated IndexedDB key to be rejected")
	}
}

func TestIndexedDBComparerUsesSemanticStringOrdering(t *testing.T) {
	makeKey := func(value string) []byte {
		key := []byte{0, 2, 12, 1, 4, 1, 1, byte(len(value))}
		return append(key, utf16BE(value)...)
	}
	comparer := indexedDBComparer{}
	if result := comparer.Compare(makeKey("aa"), makeKey("z")); result >= 0 {
		t.Fatalf("expected aa to sort before z, got %d", result)
	}
	if result := comparer.Compare(makeKey("z"), makeKey("aa")); result <= 0 {
		t.Fatalf("expected z to sort after aa, got %d", result)
	}
	if result := comparer.Compare(makeKey("secrets-id"), makeKey("secrets-id")); result != 0 {
		t.Fatalf("expected identical logical keys to compare equal, got %d", result)
	}
}

func makeTestEnvelope(t *testing.T, password string, plaintexts map[string]string) json.RawMessage {
	t.Helper()
	secrets := make(map[string]encryptedSecretJSON, len(plaintexts))
	index := 0
	for accountID, plaintext := range plaintexts {
		salt := make([]byte, 32)
		iv := make([]byte, 12)
		for i := range salt {
			salt[i] = byte(index + i + 1)
		}
		for i := range iv {
			iv[i] = byte(index + i + 41)
		}
		key := pbkdf2.Key([]byte(password), salt, Iterations, 32, sha256.New)
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		secrets[accountID] = encryptedSecretJSON{
			Mnemonic:   base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, []byte(plaintext), nil)),
			Salt:       ints(salt),
			PasswordIV: ints(iv),
		}
		index++
	}
	secretsJSON, err := json.Marshal(secrets)
	if err != nil {
		t.Fatal(err)
	}
	value := []byte{0xff, 0x15, 0x6f}
	value = append(value, valuePropertyMarker...)
	var length [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(length[:], uint64(len(secretsJSON)))
	value = append(value, length[:n]...)
	value = append(value, secretsJSON...)
	value = append(value, 0x7b, 0x01)

	key := append([]byte{0, 2, 12, 1, 4, 1, 1, 10}, utf16BE("secrets-id")...)
	raw, err := json.Marshal(rawVaultEnvelope{
		RecordKeyBase64:   base64.StdEncoding.EncodeToString(key),
		RecordValueBase64: base64.StdEncoding.EncodeToString(value),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ints(data []byte) []int {
	result := make([]int, len(data))
	for i, value := range data {
		result[i] = int(value)
	}
	return result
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
