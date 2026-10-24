package phantom

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestParseDecryptRecover(t *testing.T) {
	raw := makeTestEnvelope(t, "correct password", "seed-one", 1)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	inspection := Inspect(parsed)
	if inspection.Layers != 2 || inspection.MasterKey.ScryptN != 4096 || inspection.MasterKey.Cipher != "xsalsa20-poly1305" {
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
	parsed, err := Parse(makeTestEnvelope(t, "correct", "seed-one", 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestSeedAuthenticationFailureIsNotPasswordMismatch(t *testing.T) {
	parsed, err := Parse(makeTestEnvelope(t, "correct", "seed-one", 3))
	if err != nil {
		t.Fatal(err)
	}
	last := len(parsed.Seed.Encrypted) - 1
	if parsed.Seed.Encrypted[last] == '1' {
		parsed.Seed.Encrypted = parsed.Seed.Encrypted[:last] + "2"
	} else {
		parsed.Seed.Encrypted = parsed.Seed.Encrypted[:last] + "1"
	}
	if _, err := Decrypt(parsed, "correct"); err == nil || errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected a non-password seed authentication error, got %v", err)
	}
}

func TestRecoverSupportsEntropyArray(t *testing.T) {
	entropy, err := bip39.EntropyFromMnemonic(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	values := make([]int, len(entropy))
	for i, value := range entropy {
		values[i] = int(value)
	}
	plaintext := mustMarshal(t, map[string]any{"version": 1, "identifier": "seed-one", "entropy": values})
	mnemonics, err := Recover(DecryptedSeed{SeedIdentifier: "seed-one", Plaintext: plaintext})
	if err != nil {
		t.Fatal(err)
	}
	if len(mnemonics) != 1 || mnemonics[0] != testMnemonic {
		t.Fatalf("unexpected mnemonics: %#v", mnemonics)
	}
}

func TestRecoverRejectsIncompleteEntropyObject(t *testing.T) {
	plaintext := []byte(`{"version":1,"identifier":"seed-one","entropy":{"0":1,"2":3}}`)
	if _, err := Recover(DecryptedSeed{SeedIdentifier: "seed-one", Plaintext: plaintext}); err == nil {
		t.Fatal("expected incomplete entropy to fail")
	}
}

func TestRecoverRejectsMismatchedSeedIdentifier(t *testing.T) {
	entropy, err := bip39.EntropyFromMnemonic(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	entropyObject := make(map[string]byte, len(entropy))
	for i, value := range entropy {
		entropyObject[big.NewInt(int64(i)).String()] = value
	}
	plaintext := mustMarshal(t, map[string]any{"version": 1, "identifier": "inside", "entropy": entropyObject})
	if _, err := Recover(DecryptedSeed{SeedIdentifier: "storage-key", Plaintext: plaintext}); err == nil {
		t.Fatal("expected mismatched seed identifier to fail")
	}
}

func TestExtractorEmitsOneRecordPerSeedWithoutModifyingLevelDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := decodeTestEnvelope(t, makeTestEnvelope(t, "password", "seed-one", 4))
	second := decodeTestEnvelope(t, makeTestEnvelope(t, "password", "seed-two", 5))
	if err := db.Put([]byte(EncryptionKeyName), first.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte(first.SeedStorageKey), first.Seed, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte(second.SeedStorageKey), second.Seed, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte(SeedStorageKeyPrefix+"unsupported"), []byte(`{"version":2}`), nil); err != nil {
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
	if len(warnings) != 1 || len(records) != 2 {
		t.Fatalf("records=%#v warnings=%#v", records, warnings)
	}
	for _, record := range records {
		if record.Wallet != Name {
			t.Fatalf("unexpected wallet: %s", record.Wallet)
		}
		if _, err := Parse(record.RawVault); err != nil {
			t.Fatal(err)
		}
	}
	after := directoryBytes(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only extraction modified LevelDB files")
	}
}

func TestBase58LeadingZeroes(t *testing.T) {
	want := []byte{0, 0, 1, 2, 3, 255}
	got, err := decodeBase58(encodeBase58(want))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded %v, want %v", got, want)
	}
	if _, err := decodeBase58("0OIl"); err == nil {
		t.Fatal("expected invalid base58 characters to fail")
	}
}

func makeTestEnvelope(t *testing.T, password, seedIdentifier string, discriminator byte) json.RawMessage {
	t.Helper()
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	keyText := sealTest(t, masterKey, []byte(password), discriminator)
	keyJSON := mustMarshal(t, encryptionKeyRecord{Version: 1, EncryptedKey: keyText})
	entropy, err := bip39.EntropyFromMnemonic(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	// Use decimal object keys exactly as JSON.stringify(Uint8Array) emits them.
	entropyObject := make(map[string]byte, len(entropy))
	for i, value := range entropy {
		entropyObject[big.NewInt(int64(i)).String()] = value
	}
	seedPlaintext := mustMarshal(t, map[string]any{
		"version": 1, "identifier": seedIdentifier, "name": "Test", "entropy": entropyObject,
	})
	seedText := sealTest(t, seedPlaintext, masterKey, discriminator+40)
	seedJSON := mustMarshal(t, seedRecord{Version: 1, Content: seedText})
	raw, err := json.Marshal(rawVaultEnvelope{
		EncryptionKeyStorageKey: EncryptionKeyName,
		EncryptionKey:           keyJSON,
		SeedStorageKey:          SeedStorageKeyPrefix + seedIdentifier,
		Seed:                    seedJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decodeTestEnvelope(t *testing.T, raw json.RawMessage) rawVaultEnvelope {
	t.Helper()
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope
}

func sealTest(t *testing.T, plaintext, password []byte, discriminator byte) encryptedText {
	t.Helper()
	salt := make([]byte, 16)
	nonceBytes := make([]byte, 24)
	for i := range salt {
		salt[i] = byte(i) + discriminator
	}
	for i := range nonceBytes {
		nonceBytes[i] = byte(i) + discriminator + 17
	}
	derivedKey, err := scrypt.Key(password, salt, scryptN, scryptR, scryptP, derivedKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], derivedKey)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	return encryptedText{
		Encrypted: encodeBase58(secretbox.Seal(nil, plaintext, &nonce, &key)),
		Nonce:     encodeBase58(nonceBytes), KDF: "scrypt", Salt: encodeBase58(salt),
		Iterations: 10000, Digest: "sha256",
	}
}

func encodeBase58(value []byte) string {
	number := new(big.Int).SetBytes(value)
	base := big.NewInt(58)
	zero := new(big.Int)
	modulus := new(big.Int)
	var encoded []byte
	for number.Cmp(zero) > 0 {
		number.DivMod(number, base, modulus)
		encoded = append(encoded, base58Alphabet[modulus.Int64()])
	}
	for _, item := range value {
		if item != 0 {
			break
		}
		encoded = append(encoded, '1')
	}
	for left, right := 0, len(encoded)-1; left < right; left, right = left+1, right-1 {
		encoded[left], encoded[right] = encoded[right], encoded[left]
	}
	return string(encoded)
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
