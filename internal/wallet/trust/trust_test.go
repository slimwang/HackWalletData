package trust

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"

	"github.com/slimwang/HackWalletData/internal/types"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestParseDecryptRecover(t *testing.T) {
	raw := makeTestEnvelope(t, "correct password")
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	inspection := Inspect(parsed)
	if inspection.Password.KDF != "pbkdf2-hmac-sha512" || inspection.Password.DerivedKeyBytes != 512 {
		t.Fatalf("unexpected password inspection: %+v", inspection.Password)
	}
	if inspection.Vault.Cipher != "aes-256-gcm" || inspection.Vault.IVBytes != 16 || len(inspection.StoredKeys) != 1 {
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
	parsed, err := Parse(makeTestEnvelope(t, "correct"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(parsed, "wrong"); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
}

func TestStoredKeyMACFailureIsNotPasswordMismatch(t *testing.T) {
	parsed, err := Parse(makeTestEnvelope(t, "correct"))
	if err != nil {
		t.Fatal(err)
	}
	key := parsed.StoredKeys["wallet-one"]
	key.MAC[0] ^= 1
	parsed.StoredKeys["wallet-one"] = key
	if _, err := Decrypt(parsed, "correct"); err == nil || errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("expected a non-password StoredKey authentication error, got %v", err)
	}
}

func TestRecoverRejectsInvalidMnemonic(t *testing.T) {
	state := DecryptedState{StoredKeys: []DecryptedStoredKey{{
		ID: "wallet-one", Type: "mnemonic",
		Plaintext: []byte("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"),
	}}}
	if _, err := Recover(state); err == nil {
		t.Fatal("expected invalid mnemonic to fail")
	}
}

func TestExtractorPreservesRequiredRecordsWithoutModifyingLevelDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(makeTestEnvelope(t, "password"), &envelope); err != nil {
		t.Fatal(err)
	}
	for key, value := range envelope.Records {
		if err := db.Put([]byte(key), value, nil); err != nil {
			t.Fatal(err)
		}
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

func TestExtractorPreservesPasskeyBridgeForLaterRecovery(t *testing.T) {
	dir := makeTestLevelDB(t, map[string]json.RawMessage{
		StoreStorageKey:        json.RawMessage(`["persist",1,{"settings":{"passkeyId":"credential-id"}}]`),
		PasskeyVaultStorageKey: json.RawMessage(`{"data":"encrypted"}`),
		PasskeyKDFStorageKey:   json.RawMessage(`{"salt":"00"}`),
	})

	records, warnings, err := Extract(dir, "chrome", "Default")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || len(warnings) != 0 {
		t.Fatalf("records=%#v warnings=%#v", records, warnings)
	}
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(records[0].RawVault, &envelope); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{StoreStorageKey, PasskeyVaultStorageKey, PasskeyKDFStorageKey} {
		if _, ok := envelope.Records[key]; !ok {
			t.Fatalf("RawVault did not preserve %s", key)
		}
	}
	parsed, err := Parse(records[0].RawVault)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Authentication != types.AuthenticationWebAuthnPlatform {
		t.Fatalf("unexpected authentication method %q", parsed.Authentication)
	}
	if _, err := Decrypt(parsed, "irrelevant"); err == nil {
		t.Fatal("expected passkey authentication to be unsupported")
	} else {
		var unsupported *types.UnsupportedAuthenticationError
		if !errors.As(err, &unsupported) || unsupported.Method != types.AuthenticationWebAuthnPlatform {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}

func TestParseRejectsActivePasskeyWithoutCompleteBridge(t *testing.T) {
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(makeTestEnvelope(t, "password"), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Records[StoreStorageKey] = json.RawMessage(`["persist",1,{"settings":{"passkeyId":"credential-id"}}]`)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), "missing the active passkey bridge") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestExtractorIgnoresStalePasskeyBridgeWhenStoreUsesPassword(t *testing.T) {
	dir := makeTestLevelDB(t, map[string]json.RawMessage{
		StoreStorageKey:        json.RawMessage(`["persist",1,{"settings":{"passkeyId":null}}]`),
		PasskeyVaultStorageKey: json.RawMessage(`{"data":"stale"}`),
		PasskeyKDFStorageKey:   json.RawMessage(`{"salt":"00"}`),
	})

	records, warnings, err := Extract(dir, "chrome", "Profile 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || len(warnings) != 0 {
		t.Fatalf("records=%#v warnings=%#v", records, warnings)
	}
	parsed, err := Parse(records[0].RawVault)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Authentication != types.AuthenticationPassword {
		t.Fatalf("unexpected authentication method %q", parsed.Authentication)
	}
	if _, err := Decrypt(parsed, "password"); err != nil {
		t.Fatalf("stale passkey bridge disabled password recovery: %v", err)
	}
}

func makeTestLevelDB(t *testing.T, extra map[string]json.RawMessage) string {
	t.Helper()
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(makeTestEnvelope(t, "password"), &envelope); err != nil {
		t.Fatal(err)
	}
	for key, value := range envelope.Records {
		if err := db.Put([]byte(key), value, nil); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range extra {
		if err := db.Put([]byte(key), value, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func makeTestEnvelope(t *testing.T, password string) json.RawMessage {
	t.Helper()
	return buildTestEnvelope(t, password, 0)
}

// iterations of 0 writes no iteration field, matching Trust Wallet 2.91.2.
func makeTestEnvelopeWithIterations(t *testing.T, password string, iterations int) json.RawMessage {
	t.Helper()
	return buildTestEnvelope(t, password, iterations)
}

func buildTestEnvelope(t *testing.T, password string, iterations int) json.RawMessage {
	t.Helper()
	return buildTestEnvelopeSplit(t, password, iterations, 0)
}

// storedKeyIterations of 0 encrypts the StoredKey under the same secret as the
// Vault. A non-zero value models Trust Wallet raising only the Vault count.
func buildTestEnvelopeSplit(t *testing.T, password string, iterations, storedKeyIterations int) json.RawMessage {
	t.Helper()
	// An out-of-range count is written to the record verbatim but never used to
	// derive, since Parse rejects it before any key derivation happens.
	derivationIterations := iterations
	if derivationIterations <= 0 || derivationIterations > maxPasswordIterations {
		derivationIterations = defaultPasswordIterations
	}
	passwordSalt := []byte("0123456789abcdef0123456789abcdef")
	unlockSecret := deriveUnlockSecret(password, passwordSalt, derivationIterations)
	storedKeySecret := unlockSecret
	if storedKeyIterations > 0 {
		storedKeySecret = deriveUnlockSecret(password, passwordSalt, storedKeyIterations)
	}

	storedKey := makeTestStoredKey(t, "wallet-one", storedKeySecret, testMnemonic)
	storedRaw, err := json.Marshal(storedKey)
	if err != nil {
		t.Fatal(err)
	}
	walletListRaw := mustMarshal(t, []string{"wallet-one"})

	vaultID := "vault-one"
	vaultPlaintext := mustMarshal(t, vaultState{VaultID: vaultID, WalletIDsKey: WalletIDsKeyPrefix + vaultID})
	vaultSalt := []byte("abcdef0123456789abcdef0123456789")
	vaultIV := []byte("0123456789abcdef")
	vaultKey := pbkdf2.Key([]byte(unlockSecret), vaultSalt, vaultIterations, 32, sha256.New)
	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(vaultIV))
	if err != nil {
		t.Fatal(err)
	}
	vaultRaw := mustMarshal(t, browserVaultJSON{
		Data: base64.StdEncoding.EncodeToString(gcm.Seal(nil, vaultIV, vaultPlaintext, nil)),
		IV:   base64.StdEncoding.EncodeToString(vaultIV), Salt: base64.StdEncoding.EncodeToString(vaultSalt),
	})
	passwordRaw := mustMarshal(t, passwordKDFJSON{
		Salt: "0x" + hex.EncodeToString(passwordSalt), Iterations: iterations,
	})
	quotedVault := mustMarshal(t, string(vaultRaw))
	quotedPassword := mustMarshal(t, string(passwordRaw))

	raw, err := json.Marshal(rawVaultEnvelope{Records: map[string]json.RawMessage{
		PasswordKDFStorageKey:        quotedPassword,
		VaultStorageKey:              quotedVault,
		WalletIDsKeyPrefix + vaultID: walletListRaw,
		"wallet-one":                 storedRaw,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func makeTestStoredKey(t *testing.T, id, password, mnemonic string) storedKeyJSON {
	t.Helper()
	const (
		n = 1024
		r = 8
		p = 1
	)
	salt := []byte("stored-key-salt-0123456789abcdef")
	iv := []byte("abcdef0123456789")
	derived, err := scrypt.Key([]byte(password), salt, n, r, p, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(mnemonic))
	cipher.NewCTR(block, iv).XORKeyStream(ciphertext, []byte(mnemonic))
	hash := sha3.NewLegacyKeccak256()
	_, _ = hash.Write(derived[16:])
	_, _ = hash.Write(ciphertext)
	mac := hash.Sum(nil)
	if subtle.ConstantTimeCompare(mac, mac) != 1 {
		t.Fatal("unexpected MAC comparison failure")
	}

	key := storedKeyJSON{ID: id, Name: "Test", Type: "mnemonic"}
	key.Crypto.Cipher = "aes-128-ctr"
	key.Crypto.Ciphertext = hex.EncodeToString(ciphertext)
	key.Crypto.CipherParams.IV = hex.EncodeToString(iv)
	key.Crypto.KDF = "scrypt"
	key.Crypto.KDFParams.DKLen = 32
	key.Crypto.KDFParams.N = n
	key.Crypto.KDFParams.R = r
	key.Crypto.KDFParams.P = p
	key.Crypto.KDFParams.Salt = hex.EncodeToString(salt)
	key.Crypto.MAC = hex.EncodeToString(mac)
	return key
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

// Trust Wallet records its own PBKDF2 iteration count and has raised it beyond
// the 20000 that 2.91.2 implied. Recovery must follow the record, not the
// historical default, and Inspect must report what the record actually says.
func TestPasswordIterationsFollowTheRecord(t *testing.T) {
	const recorded = 210000

	legacy, err := Parse(makeTestEnvelope(t, "trust-password"))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.PasswordIterations != defaultPasswordIterations {
		t.Errorf("omitted iterations = %d, want %d", legacy.PasswordIterations, defaultPasswordIterations)
	}

	raw := makeTestEnvelopeWithIterations(t, "trust-password", recorded)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PasswordIterations != recorded {
		t.Fatalf("recorded iterations = %d, want %d", parsed.PasswordIterations, recorded)
	}
	if got := Inspect(parsed).Password.Iterations; got != recorded {
		t.Errorf("Inspect reported %d iterations, want %d from the record", got, recorded)
	}
	if _, err := Decrypt(parsed, "trust-password"); err != nil {
		t.Errorf("decrypt with recorded iterations: %v", err)
	}
	if _, err := Decrypt(parsed, "wrong-password"); !errors.Is(err, ErrPasswordMismatch) {
		t.Errorf("wrong password error = %v, want ErrPasswordMismatch", err)
	}
}

func TestParseRejectsOutOfRangePasswordIterations(t *testing.T) {
	for _, iterations := range []int{-1, maxPasswordIterations + 1} {
		if _, err := Parse(makeTestEnvelopeWithIterations(t, "trust-password", iterations)); err == nil {
			t.Errorf("iterations=%d was accepted", iterations)
		}
	}
}

// Trust Wallet raised the Vault PBKDF2 count to 210000 but Wallet Core still
// encrypts StoredKeys under the 20000-iteration secret, so a single profile
// carries both. Recovery must fall back rather than report a wrong password.
func TestStoredKeyFallsBackToLegacyIterationSecret(t *testing.T) {
	const recorded = 25000

	raw := buildTestEnvelopeSplit(t, "trust-password", recorded, defaultPasswordIterations)
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PasswordIterations != recorded {
		t.Fatalf("PasswordIterations = %d, want %d", parsed.PasswordIterations, recorded)
	}

	state, err := Decrypt(parsed, "trust-password")
	if err != nil {
		t.Fatalf("split-iteration profile did not decrypt: %v", err)
	}
	if len(state.StoredKeys) != 1 {
		t.Fatalf("decrypted %d StoredKeys, want 1", len(state.StoredKeys))
	}

	// The fallback must not turn a genuinely wrong password into a match.
	if _, err := Decrypt(parsed, "wrong-password"); !errors.Is(err, ErrPasswordMismatch) {
		t.Errorf("wrong password error = %v, want ErrPasswordMismatch", err)
	}
}
