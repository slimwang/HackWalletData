package trust

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/passworder"
	"github.com/slimwang/hackwalletdata/internal/wallet/storedjson"
)

const (
	// Trust Wallet 2.91.2 omitted the iteration count and derived the unlock secret with 20000. Later versions
	// record their own count, which has since risen to 210000, so the stored value wins whenever it is present.
	defaultPasswordIterations = 20000
	maxPasswordIterations     = 10_000_000
	passwordKeyBytes          = 512
	// vaultIterations derives the trust:vault key from the unlock secret; Trust Wallet does not record it.
	vaultIterations = 10000
)

// envelope is the raw vault this build records: every Trust Wallet record recovery reads, as stored.
type envelope struct {
	Records map[string]json.RawMessage `json:"records"`
}

type passwordKDFJSON struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations,omitempty"`
}

type parsedVault struct {
	authentication     vault.AuthenticationMethod
	passwordSalt       []byte
	passwordIterations int
	cipher             passworder.Vault // trust:vault, sealed under the unlock secret
	walletLists        map[string][]string
	storedKeys         map[string]storedKey
}

type inspection struct {
	Authentication vault.AuthenticationMethod `json:"authentication"`
	Password       passwordInspection         `json:"password_derivation"`
	Vault          vaultInspection            `json:"vault_encryption"`
	WalletLists    int                        `json:"wallet_list_count"`
	StoredKeys     []storedKeyInspection      `json:"stored_keys"`
}

type passwordInspection struct {
	KDF             string `json:"kdf"`
	Iterations      int    `json:"iterations"`
	DerivedKeyBytes int    `json:"derived_key_bytes"`
	SaltBytes       int    `json:"salt_bytes"`
}

type vaultInspection struct {
	KDF                string `json:"kdf"`
	Iterations         int    `json:"iterations"`
	Cipher             string `json:"cipher"`
	SaltBytes          int    `json:"salt_bytes"`
	IVBytes            int    `json:"iv_bytes"`
	DataBytes          int    `json:"data_bytes"`
	AuthenticatorBytes int    `json:"authenticator_bytes"`
}

func parse(raw []byte) (parsedVault, error) {
	var stored envelope
	if err := json.Unmarshal(raw, &stored); err != nil {
		return parsedVault{}, fmt.Errorf("parse vault envelope: %w", err)
	}
	if len(stored.Records) == 0 {
		return parsedVault{}, errors.New("vault envelope holds no records")
	}
	records := stored.Records

	authentication, err := parseAuthentication(records)
	if err != nil {
		return parsedVault{}, err
	}
	salt, iterations, err := parsePasswordKDF(records)
	if err != nil {
		return parsedVault{}, err
	}
	cipher, err := parseBrowserVault(records)
	if err != nil {
		return parsedVault{}, err
	}
	walletLists, err := parseWalletLists(records)
	if err != nil {
		return parsedVault{}, err
	}
	storedKeys, err := parseStoredKeys(records, walletLists)
	if err != nil {
		return parsedVault{}, err
	}
	return parsedVault{
		authentication:     authentication,
		passwordSalt:       salt,
		passwordIterations: iterations,
		cipher:             cipher,
		walletLists:        walletLists,
		storedKeys:         storedKeys,
	}, nil
}

// parseAuthentication tells a password wallet from one unlocked by a platform passkey, whose bridge records
// must then be complete. The store's passkeyId is authoritative when present; otherwise the bridge decides.
func parseAuthentication(records map[string]json.RawMessage) (vault.AuthenticationMethod, error) {
	_, hasPasskeyVault := records[passkeyVaultKey]
	_, hasPasskeyKDF := records[passkeyKDFKey]
	if hasPasskeyVault != hasPasskeyKDF {
		return "", errors.New("vault holds an incomplete passkey bridge")
	}
	active, known := passkeyActive(records[storeKey])
	switch {
	case known && active && !hasPasskeyVault:
		return "", errors.New("vault is missing the active passkey bridge")
	case known && active, !known && hasPasskeyVault:
		return vault.AuthenticationWebAuthnPlatform, nil
	default:
		return vault.AuthenticationPassword, nil
	}
}

// passkeyActive reads settings.passkeyId from the persisted store, the third element of ["persist", n, state].
func passkeyActive(raw json.RawMessage) (active, known bool) {
	if len(raw) == 0 {
		return false, false
	}
	decoded, err := storedjson.Unquote(raw)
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

func parsePasswordKDF(records map[string]json.RawMessage) ([]byte, int, error) {
	raw, err := requiredRecord(records, passwordKDFKey)
	if err != nil {
		return nil, 0, err
	}
	var kdf passwordKDFJSON
	if err := json.Unmarshal(raw, &kdf); err != nil {
		return nil, 0, fmt.Errorf("parse %s: %w", passwordKDFKey, err)
	}
	salt, err := decodeHex(kdf.Salt)
	if err != nil || len(salt) == 0 {
		return nil, 0, errors.New("invalid password salt")
	}
	iterations := kdf.Iterations
	if iterations == 0 {
		iterations = defaultPasswordIterations
	}
	if iterations < 0 || iterations > maxPasswordIterations {
		return nil, 0, fmt.Errorf("password iteration count %d is out of range", iterations)
	}
	return salt, iterations, nil
}

func parseBrowserVault(records map[string]json.RawMessage) (passworder.Vault, error) {
	raw, err := requiredRecord(records, vaultKey)
	if err != nil {
		return passworder.Vault{}, err
	}
	cipher, err := passworder.Parse(raw)
	if err != nil {
		return passworder.Vault{}, fmt.Errorf("%s: %w", vaultKey, err)
	}
	// Trust Wallet derives this key with fixed parameters, whatever the record carries.
	cipher.Hash, cipher.Iterations = "", vaultIterations
	return cipher, nil
}

// parseWalletLists returns each list's StoredKey IDs by list key; a bundle holds at least one list.
func parseWalletLists(records map[string]json.RawMessage) (map[string][]string, error) {
	walletLists := make(map[string][]string)
	for key, record := range records {
		if !strings.HasPrefix(key, walletListPrefix) {
			continue
		}
		decoded, err := storedjson.Unquote(record)
		if err != nil {
			return nil, fmt.Errorf("wallet list %q: %w", key, err)
		}
		var ids []string
		if err := json.Unmarshal(decoded, &ids); err != nil || len(ids) == 0 {
			return nil, fmt.Errorf("wallet list %q is invalid or empty", key)
		}
		if slices.Contains(ids, "") {
			return nil, fmt.Errorf("wallet list %q holds an empty ID", key)
		}
		walletLists[key] = ids
	}
	if len(walletLists) == 0 {
		return nil, fmt.Errorf("vault holds no %s record", walletListPrefix)
	}
	return walletLists, nil
}

// parseStoredKeys parses every StoredKey a wallet list names; at least one must hold a mnemonic.
func parseStoredKeys(records map[string]json.RawMessage, walletLists map[string][]string) (map[string]storedKey, error) {
	storedKeys := make(map[string]storedKey)
	hasMnemonic := false
	for _, id := range everyWalletID(walletLists) {
		record, ok := records[id]
		if !ok {
			return nil, fmt.Errorf("wallet %q has no StoredKey record", id)
		}
		decoded, err := storedjson.Unquote(record)
		if err != nil {
			return nil, fmt.Errorf("StoredKey %q: %w", id, err)
		}
		key, err := parseStoredKey(id, decoded)
		if err != nil {
			return nil, err
		}
		storedKeys[id] = key
		hasMnemonic = hasMnemonic || key.holdsMnemonic()
	}
	if !hasMnemonic {
		return nil, errors.New("vault holds no mnemonic StoredKey")
	}
	return storedKeys, nil
}

// everyWalletID returns the StoredKey IDs of all wallet lists, deduplicated and ordered by list key, so a
// result never depends on map iteration order.
func everyWalletID(walletLists map[string][]string) []string {
	var ids []string
	for _, key := range slices.Sorted(maps.Keys(walletLists)) {
		for _, id := range walletLists[key] {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func requiredRecord(records map[string]json.RawMessage, key string) ([]byte, error) {
	record, ok := records[key]
	if !ok {
		return nil, fmt.Errorf("vault is missing %s", key)
	}
	decoded, err := storedjson.Unquote(record)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return decoded, nil
}

func decodeHex(value string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(value, "0x"))
}

func (v parsedVault) Inspect() any {
	details := inspection{
		Authentication: v.authentication,
		Password: passwordInspection{
			KDF:             "pbkdf2-hmac-sha512",
			Iterations:      v.passwordIterations,
			DerivedKeyBytes: passwordKeyBytes,
			SaltBytes:       len(v.passwordSalt),
		},
		Vault: vaultInspection{
			KDF:                "pbkdf2-hmac-sha256",
			Iterations:         vaultIterations,
			Cipher:             "aes-256-gcm",
			SaltBytes:          len(v.cipher.Salt),
			IVBytes:            len(v.cipher.IV),
			DataBytes:          len(v.cipher.Data),
			AuthenticatorBytes: 16,
		},
		WalletLists: len(v.walletLists),
	}
	for _, id := range slices.Sorted(maps.Keys(v.storedKeys)) {
		details.StoredKeys = append(details.StoredKeys, v.storedKeys[id].inspect())
	}
	return details
}
