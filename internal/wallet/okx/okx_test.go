package okx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/crypto/pbkdf2"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

var testDeviceContext = DeviceContext{
	PlatformOS:  "mac",
	ExtensionID: ExtensionID,
	CPUModel:    "Test CPU",
}

func TestParseDecryptRecoverDeviceBoundVault(t *testing.T) {
	raw := makeTestEnvelope(t, "correct horse", "SHA-256", true, []bool{true, true, true})
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	inspection := Inspect(parsed)
	if inspection.KDF != "pbkdf2-sha256" || !inspection.DeviceBound || len(inspection.DeviceFactors) != 3 {
		t.Fatalf("unexpected inspection: %+v", inspection)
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
		t.Fatalf("unexpected mnemonics: %#v", mnemonics)
	}
}

func TestDecryptSupportsSHA512WithoutDeviceBinding(t *testing.T) {
	parsed, err := Parse(makeTestEnvelope(t, "password", "SHA-512", false, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "password"); err != nil {
		t.Fatal(err)
	}
}

func TestDecryptRejectsWrongPassword(t *testing.T) {
	parsed, err := Parse(makeTestEnvelope(t, "correct", "SHA-256", true, []bool{true, true, true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestParserRejectsMissingRequiredDeviceFactor(t *testing.T) {
	raw := makeTestEnvelope(t, "password", "SHA-256", true, []bool{true, true, true})
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.DeviceContext.CPUModel = ""
	raw = mustMarshal(t, envelope)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "password"); err == nil {
		t.Fatal("expected missing CPU device factor to fail")
	}
}

func TestEmptyDeviceFactorDoesNotAppendSHA256OfEmptyString(t *testing.T) {
	for _, parsed := range []ParsedVault{
		{RandomPasswordVersion: 0, SuccessfulList: []bool{true}},
		{RandomPasswordVersion: 1, SuccessfulList: []bool{false, false, false}},
	} {
		password, err := randomPassword(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if password != "" {
			t.Fatalf("empty device input produced %q, want an empty suffix", password)
		}
	}
}

func TestExtractorUsesBackupAndDoesNotModifyLevelDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTestEnvelope(t, "password", "SHA-256", false, nil)
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte("backupKeyring"), envelope.KeyringController, nil); err != nil {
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
	if len(warnings) != 0 || len(records) != 1 || records[0].Wallet != Name {
		t.Fatalf("records=%#v warnings=%#v", records, warnings)
	}
	parsed, err := Parse(records[0].RawVault)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.EnableRandom {
		t.Fatal("expected device binding to be disabled")
	}
	after := directoryBytes(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-only extraction modified LevelDB files")
	}
}

func makeTestEnvelope(t *testing.T, password, hashName string, enableRandom bool, successful []bool) json.RawMessage {
	t.Helper()
	plaintext, err := json.Marshal([]map[string]any{{
		"type": "HD Key Tree",
		"data": map[string]any{"mnemonic": testMnemonic},
	}})
	if err != nil {
		t.Fatal(err)
	}
	params := randomPasswordParams{Version: 1, SuccessfulList: successful}
	parsed := ParsedVault{
		EnableRandom: enableRandom, RandomPasswordVersion: params.Version,
		SuccessfulList: successful, DeviceContext: testDeviceContext,
	}
	if enableRandom {
		devicePassword, err := randomPassword(parsed)
		if err != nil {
			t.Fatal(err)
		}
		password += devicePassword
	}
	salt := []byte("0123456789abcdef0123456789abcdef")
	iv := []byte("0123456789abcdef")
	iterations := 12000
	var hashFactory func() hash.Hash
	if hashName == "SHA-512" {
		hashFactory = sha512.New
	} else {
		hashFactory = sha256.New
	}
	key := pbkdf2.Key([]byte(password), salt, iterations, 32, hashFactory)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		t.Fatal(err)
	}
	vaultBytes, err := json.Marshal(map[string]any{
		"data": base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, plaintext, nil)),
		"iv":   base64.StdEncoding.EncodeToString(iv),
		"salt": base64.StdEncoding.EncodeToString(salt),
		"keyMetadata": map[string]any{
			"algorithm": "PBKDF2",
			"params": map[string]any{
				"hash": hashName, "iterations": iterations,
				"randomPasswordParams": params,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	controller, err := json.Marshal(map[string]any{
		"enableRandom": enableRandom,
		"vaultV2":      string(vaultBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rawVaultEnvelope{
		StorageKey: "KeyringController", KeyringController: controller, DeviceContext: testDeviceContext,
	})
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
