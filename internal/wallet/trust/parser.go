package trust

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/slimwang/HackWalletData/internal/types"
)

const (
	Name        = "trust"
	ExtensionID = "egjidjbpglichdcondbcbdnbeeppgdph"
	Format      = "trust-wallet-extension-v2"

	//nolint:gosec // G101: a LevelDB key name, not a credential.
	PasswordKDFStorageKey  = "trust:pbkdf2"
	VaultStorageKey        = "trust:vault"
	WalletIDsKeyPrefix     = "trust:wallets:"
	StoreStorageKey        = "trust:store"
	PasskeyVaultStorageKey = "passkey:vault"
	PasskeyKDFStorageKey   = "trust:passkeys:pbkdf2"

	// Trust Wallet 2.91.2 omitted the iteration count and derived the unlock
	// secret with 20000. Later versions record their own count, which has since
	// risen to 210000, so the stored value wins whenever it is present.
	defaultPasswordIterations = 20000
	maxPasswordIterations     = 10_000_000
	passwordKeyBytes          = 512
	vaultIterations           = 10000
)

type rawVaultEnvelope struct {
	Records map[string]json.RawMessage `json:"records"`
}

type passwordKDFJSON struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations,omitempty"`
}

type browserVaultJSON struct {
	Data string `json:"data"`
	IV   string `json:"iv"`
	Salt string `json:"salt"`
}

type storedKeyJSON struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Crypto storedKeyCrypto `json:"crypto"`
}

type storedKeyCrypto struct {
	Cipher       string `json:"cipher"`
	Ciphertext   string `json:"ciphertext"`
	CipherParams struct {
		IV string `json:"iv"`
	} `json:"cipherparams"`
	KDF       string `json:"kdf"`
	KDFParams struct {
		DKLen int    `json:"dklen"`
		N     int    `json:"n"`
		P     int    `json:"p"`
		R     int    `json:"r"`
		Salt  string `json:"salt"`
	} `json:"kdfparams"`
	MAC string `json:"mac"`
}

type ParsedVault struct {
	Authentication     types.AuthenticationMethod
	PasswordSalt       []byte
	PasswordIterations int
	VaultData          []byte
	VaultIV            []byte
	VaultSalt          []byte
	WalletLists        map[string][]string
	StoredKeys         map[string]ParsedStoredKey
}

type ParsedStoredKey struct {
	ID         string
	Name       string
	Type       string
	Cipher     string
	Ciphertext []byte
	IV         []byte
	KDF        string
	DKLen      int
	N          int
	P          int
	R          int
	Salt       []byte
	MAC        []byte
}

type Inspection struct {
	Authentication types.AuthenticationMethod `json:"authentication"`
	Password       PasswordInspection         `json:"password_derivation"`
	Vault          VaultInspection            `json:"vault_encryption"`
	WalletLists    int                        `json:"wallet_list_count"`
	StoredKeys     []StoredKeyInspection      `json:"stored_keys"`
}

type PasswordInspection struct {
	KDF             string `json:"kdf"`
	Iterations      int    `json:"iterations"`
	DerivedKeyBytes int    `json:"derived_key_bytes"`
	SaltBytes       int    `json:"salt_bytes"`
}

type VaultInspection struct {
	KDF                string `json:"kdf"`
	Iterations         int    `json:"iterations"`
	Cipher             string `json:"cipher"`
	SaltBytes          int    `json:"salt_bytes"`
	IVBytes            int    `json:"iv_bytes"`
	DataBytes          int    `json:"data_bytes"`
	AuthenticatorBytes int    `json:"authenticator_bytes"`
}

type StoredKeyInspection struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	KDF       string `json:"kdf"`
	N         int    `json:"n"`
	R         int    `json:"r"`
	P         int    `json:"p"`
	DKLen     int    `json:"dklen"`
	Cipher    string `json:"cipher"`
	SaltBytes int    `json:"salt_bytes"`
	IVBytes   int    `json:"iv_bytes"`
	DataBytes int    `json:"data_bytes"`
}

func Parse(raw json.RawMessage) (ParsedVault, error) {
	var envelope rawVaultEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ParsedVault{}, fmt.Errorf("invalid Trust Wallet RawVault envelope: %w", err)
	}
	if len(envelope.Records) == 0 {
		return ParsedVault{}, errors.New("Trust Wallet RawVault contains no records")
	}

	authentication, err := parseAuthentication(envelope.Records)
	if err != nil {
		return ParsedVault{}, err
	}
	passwordSalt, passwordIterations, err := parsePasswordKDF(envelope.Records)
	if err != nil {
		return ParsedVault{}, err
	}
	vault, err := parseBrowserVault(envelope.Records)
	if err != nil {
		return ParsedVault{}, err
	}
	walletLists, referencedIDs, err := parseWalletLists(envelope.Records)
	if err != nil {
		return ParsedVault{}, err
	}
	storedKeys, err := parseStoredKeys(envelope.Records, referencedIDs)
	if err != nil {
		return ParsedVault{}, err
	}

	return ParsedVault{
		Authentication:     authentication,
		PasswordSalt:       passwordSalt,
		PasswordIterations: passwordIterations,

		VaultData:   vault.Data,
		VaultIV:     vault.IV,
		VaultSalt:   vault.Salt,
		WalletLists: walletLists,
		StoredKeys:  storedKeys,
	}, nil
}

func parseAuthentication(records map[string]json.RawMessage) (types.AuthenticationMethod, error) {
	_, hasPasskeyVault := records[PasskeyVaultStorageKey]
	_, hasPasskeyKDF := records[PasskeyKDFStorageKey]
	if hasPasskeyVault != hasPasskeyKDF {
		return "", errors.New("Trust Wallet RawVault contains an incomplete passkey bridge")
	}
	storeActive, storeKnown := parseStoreAuthentication(records[StoreStorageKey])
	if storeKnown && storeActive && !hasPasskeyVault {
		return "", errors.New("Trust Wallet RawVault is missing the active passkey bridge")
	}
	if (storeKnown && storeActive) || (!storeKnown && hasPasskeyVault) {
		return types.AuthenticationWebAuthnPlatform, nil
	}
	return types.AuthenticationPassword, nil
}

func parsePasswordKDF(records map[string]json.RawMessage) ([]byte, int, error) {
	passwordRaw, err := requiredRecord(records, PasswordKDFStorageKey)
	if err != nil {
		return nil, 0, err
	}
	var passwordKDF passwordKDFJSON
	if err := json.Unmarshal(passwordRaw, &passwordKDF); err != nil {
		return nil, 0, fmt.Errorf("invalid Trust Wallet %s record: %w", PasswordKDFStorageKey, err)
	}
	salt, err := decodeHex(passwordKDF.Salt)
	if err != nil || len(salt) == 0 {
		return nil, 0, errors.New("invalid Trust Wallet password salt")
	}
	iterations := passwordKDF.Iterations
	if iterations == 0 {
		iterations = defaultPasswordIterations
	}
	if iterations < 0 || iterations > maxPasswordIterations {
		return nil, 0, fmt.Errorf("Trust Wallet password iteration count %d is out of range", iterations)
	}
	return salt, iterations, nil
}

type browserVault struct {
	Data []byte
	IV   []byte
	Salt []byte
}

func parseBrowserVault(records map[string]json.RawMessage) (browserVault, error) {
	vaultRaw, err := requiredRecord(records, VaultStorageKey)
	if err != nil {
		return browserVault{}, err
	}
	var vault browserVaultJSON
	if err := json.Unmarshal(vaultRaw, &vault); err != nil {
		return browserVault{}, fmt.Errorf("invalid Trust Wallet %s record: %w", VaultStorageKey, err)
	}
	data, err := decodeBase64(vault.Data)
	if err != nil || len(data) < 17 {
		return browserVault{}, errors.New("invalid Trust Wallet Vault ciphertext")
	}
	iv, err := decodeBase64(vault.IV)
	if err != nil || len(iv) == 0 {
		return browserVault{}, errors.New("invalid Trust Wallet Vault IV")
	}
	salt, err := decodeBase64(vault.Salt)
	if err != nil || len(salt) == 0 {
		return browserVault{}, errors.New("invalid Trust Wallet Vault salt")
	}
	return browserVault{Data: data, IV: iv, Salt: salt}, nil
}

func parseWalletLists(records map[string]json.RawMessage) (map[string][]string, map[string]struct{}, error) {
	walletLists := make(map[string][]string)
	referencedIDs := make(map[string]struct{})
	for key, record := range records {
		if !strings.HasPrefix(key, WalletIDsKeyPrefix) {
			continue
		}
		decoded, err := decodeStoredJSON(record)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid Trust Wallet wallet list %q: %w", key, err)
		}
		var ids []string
		if err := json.Unmarshal(decoded, &ids); err != nil || len(ids) == 0 {
			return nil, nil, fmt.Errorf("invalid or empty Trust Wallet wallet list %q", key)
		}
		walletLists[key] = ids
		for _, id := range ids {
			if id == "" {
				return nil, nil, fmt.Errorf("Trust Wallet wallet list %q contains an empty ID", key)
			}
			referencedIDs[id] = struct{}{}
		}
	}
	if len(walletLists) == 0 {
		return nil, nil, fmt.Errorf("Trust Wallet RawVault contains no %s record", WalletIDsKeyPrefix)
	}
	return walletLists, referencedIDs, nil
}

func parseStoredKeys(records map[string]json.RawMessage, referencedIDs map[string]struct{}) (map[string]ParsedStoredKey, error) {
	storedKeys := make(map[string]ParsedStoredKey, len(referencedIDs))
	mnemonicKeys := 0
	for id := range referencedIDs {
		record, ok := records[id]
		if !ok {
			return nil, fmt.Errorf("Trust Wallet wallet %q has no StoredKey record", id)
		}
		decoded, err := decodeStoredJSON(record)
		if err != nil {
			return nil, fmt.Errorf("invalid Trust Wallet StoredKey %q: %w", id, err)
		}
		parsed, err := parseStoredKey(id, decoded)
		if err != nil {
			return nil, err
		}
		storedKeys[id] = parsed
		if parsed.Type == "mnemonic" {
			mnemonicKeys++
		}
	}
	if mnemonicKeys == 0 {
		return nil, errors.New("Trust Wallet RawVault contains no mnemonic StoredKey")
	}
	return storedKeys, nil
}

func parseStoreAuthentication(raw json.RawMessage) (active, known bool) {
	if len(raw) == 0 {
		return false, false
	}
	decoded, err := decodeStoredJSON(raw)
	if err != nil {
		return false, false
	}
	var persisted []json.RawMessage
	if err := json.Unmarshal(decoded, &persisted); err != nil || len(persisted) < 3 {
		return false, false
	}
	var state struct {
		Settings struct {
			PasskeyID json.RawMessage `json:"passkeyId"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(persisted[2], &state); err != nil {
		return false, false
	}
	value := strings.TrimSpace(string(state.Settings.PasskeyID))
	return value != "" && value != "null" && value != `""`, true
}

func Inspect(parsed ParsedVault) Inspection {
	inspection := Inspection{
		Authentication: parsed.Authentication,
		Password: PasswordInspection{
			KDF: "pbkdf2-hmac-sha512", Iterations: parsed.PasswordIterations,
			DerivedKeyBytes: passwordKeyBytes, SaltBytes: len(parsed.PasswordSalt),
		},
		Vault: VaultInspection{
			KDF: "pbkdf2-hmac-sha256", Iterations: vaultIterations, Cipher: "aes-256-gcm",
			SaltBytes: len(parsed.VaultSalt), IVBytes: len(parsed.VaultIV),
			DataBytes: len(parsed.VaultData), AuthenticatorBytes: 16,
		},
		WalletLists: len(parsed.WalletLists),
	}
	ids := make([]string, 0, len(parsed.StoredKeys))
	for id := range parsed.StoredKeys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		key := parsed.StoredKeys[id]
		inspection.StoredKeys = append(inspection.StoredKeys, StoredKeyInspection{
			ID: id, Type: key.Type, KDF: key.KDF, N: key.N, R: key.R, P: key.P,
			DKLen: key.DKLen, Cipher: key.Cipher, SaltBytes: len(key.Salt),
			IVBytes: len(key.IV), DataBytes: len(key.Ciphertext),
		})
	}
	return inspection
}

func parseStoredKey(storageID string, raw []byte) (ParsedStoredKey, error) {
	var key storedKeyJSON
	if err := json.Unmarshal(raw, &key); err != nil {
		return ParsedStoredKey{}, fmt.Errorf("invalid Trust Wallet StoredKey %q JSON: %w", storageID, err)
	}
	if key.ID != "" && key.ID != storageID {
		return ParsedStoredKey{}, fmt.Errorf("Trust Wallet StoredKey ID %q does not match storage key %q", key.ID, storageID)
	}
	if key.Type != "mnemonic" && key.Type != "private-key" {
		return ParsedStoredKey{}, fmt.Errorf("unsupported Trust Wallet StoredKey type %q", key.Type)
	}
	if key.Crypto.KDF != "scrypt" || key.Crypto.Cipher != "aes-128-ctr" {
		return ParsedStoredKey{}, fmt.Errorf("unsupported Trust Wallet StoredKey KDF/cipher %q/%q", key.Crypto.KDF, key.Crypto.Cipher)
	}
	params := key.Crypto.KDFParams
	if params.DKLen != 32 || params.N < 2 || params.N > 1<<20 || params.N&(params.N-1) != 0 || params.R <= 0 || params.P <= 0 || int64(params.R)*int64(params.P) >= 1<<30 {
		return ParsedStoredKey{}, fmt.Errorf("unsafe or unsupported Trust Wallet scrypt parameters for %q", storageID)
	}
	ciphertext, err := decodeHex(key.Crypto.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return ParsedStoredKey{}, fmt.Errorf("invalid Trust Wallet StoredKey ciphertext for %q", storageID)
	}
	iv, err := decodeHex(key.Crypto.CipherParams.IV)
	if err != nil || len(iv) != 16 {
		return ParsedStoredKey{}, fmt.Errorf("invalid Trust Wallet StoredKey IV for %q", storageID)
	}
	salt, err := decodeHex(params.Salt)
	if err != nil {
		return ParsedStoredKey{}, fmt.Errorf("invalid Trust Wallet StoredKey salt for %q", storageID)
	}
	mac, err := decodeHex(key.Crypto.MAC)
	if err != nil || len(mac) != 32 {
		return ParsedStoredKey{}, fmt.Errorf("invalid Trust Wallet StoredKey MAC for %q", storageID)
	}
	return ParsedStoredKey{
		ID: storageID, Name: key.Name, Type: key.Type, Cipher: key.Crypto.Cipher,
		Ciphertext: ciphertext, IV: iv, KDF: key.Crypto.KDF, DKLen: params.DKLen,
		N: params.N, P: params.P, R: params.R, Salt: salt, MAC: mac,
	}, nil
}

func requiredRecord(records map[string]json.RawMessage, key string) ([]byte, error) {
	record, ok := records[key]
	if !ok {
		return nil, fmt.Errorf("Trust Wallet RawVault is missing %s", key)
	}
	decoded, err := decodeStoredJSON(record)
	if err != nil {
		return nil, fmt.Errorf("invalid Trust Wallet %s record: %w", key, err)
	}
	return decoded, nil
}

func decodeStoredJSON(value []byte) ([]byte, error) {
	if len(value) == 0 || !json.Valid(value) {
		return nil, errors.New("record is not valid JSON")
	}
	if value[0] != '"' {
		return append([]byte(nil), value...), nil
	}
	var encoded string
	if err := json.Unmarshal(value, &encoded); err != nil || encoded == "" || !json.Valid([]byte(encoded)) {
		return nil, errors.New("JSON string does not contain valid JSON")
	}
	return []byte(encoded), nil
}

func decodeHex(value string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(value, "0x"))
}

func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}
