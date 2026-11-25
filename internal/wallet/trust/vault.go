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
	passwordKeyBytes          = 512
	// vaultIterations is the trust:vault PBKDF2 cost the extension used before it recorded one in keyMetadata;
	// a vault that records its own count is driven by that instead.
	vaultIterations = 10000
)

// envelope is the raw vault this build records: every Trust Wallet entry recovery reads, as stored, and whether the
// persisted store names a passkey. The store itself stays out: it is hundreds of kilobytes of application state that
// can carry machine identifiers, and recovery needs only that one fact from it.
type envelope struct {
	Entries       map[string]json.RawMessage `json:"entries"`
	PasskeyActive *bool                      `json:"passkey_active,omitempty"` // absent when the store is missing or unreadable
}

type passwordKDFJSON struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations,omitempty"`
}

type parsedVault struct {
	authentication     vault.AuthenticationMethod
	passwordSalt       []byte
	passwordIterations int
	passwordParams     vault.ParamSource // where passwordIterations came from
	cipher             passworder.Vault  // trust:vault, sealed under the unlock secret
	vaultParams        vault.ParamSource // where the trust:vault iteration count came from
	walletLists        map[string][]string
	storedKeys         map[string]storedKey
}

// walletDetails is what inspect reports beside the layers: the wallet lists and the StoredKeys they name.
type walletDetails struct {
	WalletLists int             `json:"wallet_lists"`
	StoredKeys  []storedKeyInfo `json:"stored_keys"`
}

type storedKeyInfo struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

func parse(raw []byte) (parsedVault, error) {
	var stored envelope
	if err := json.Unmarshal(raw, &stored); err != nil {
		return parsedVault{}, fmt.Errorf("parse vault envelope: %w", err)
	}
	if len(stored.Entries) == 0 {
		return parsedVault{}, errors.New("vault envelope holds no entries")
	}
	entries := stored.Entries

	authentication, err := parseAuthentication(entries, stored.PasskeyActive)
	if err != nil {
		return parsedVault{}, err
	}
	salt, iterations, params, err := parsePasswordKDF(entries)
	if err != nil {
		return parsedVault{}, err
	}
	cipher, vaultParams, err := parseBrowserVault(entries)
	if err != nil {
		return parsedVault{}, err
	}
	walletLists, err := parseWalletLists(entries)
	if err != nil {
		return parsedVault{}, err
	}
	storedKeys, err := parseStoredKeys(entries, walletLists)
	if err != nil {
		return parsedVault{}, err
	}
	return parsedVault{
		authentication:     authentication,
		passwordSalt:       salt,
		passwordIterations: iterations,
		passwordParams:     params,
		cipher:             cipher,
		vaultParams:        vaultParams,
		walletLists:        walletLists,
		storedKeys:         storedKeys,
	}, nil
}

// parseAuthentication tells a password wallet from one unlocked by a platform passkey, whose bridge records
// must then be complete. The store's passkeyId is authoritative when present; otherwise the bridge decides.
func parseAuthentication(entries map[string]json.RawMessage, passkeyActive *bool) (vault.AuthenticationMethod, error) {
	_, hasPasskeyVault := entries[passkeyVaultKey]
	_, hasPasskeyKDF := entries[passkeyKDFKey]
	if hasPasskeyVault != hasPasskeyKDF {
		return "", errors.New("vault holds an incomplete passkey bridge")
	}
	known := passkeyActive != nil
	active := known && *passkeyActive
	switch {
	case active && !hasPasskeyVault:
		return "", errors.New("vault is missing the active passkey bridge")
	case active, !known && hasPasskeyVault:
		return vault.AuthenticationWebAuthnPlatform, nil
	default:
		return vault.AuthenticationPassword, nil
	}
}

// parsePasswordKDF reads the unlock secret's salt and iteration count, and whether the entry carried the count.
func parsePasswordKDF(entries map[string]json.RawMessage) ([]byte, int, vault.ParamSource, error) {
	raw, err := requiredEntry(entries, passwordKDFKey)
	if err != nil {
		return nil, 0, "", err
	}
	var kdf passwordKDFJSON
	if err := json.Unmarshal(raw, &kdf); err != nil {
		return nil, 0, "", fmt.Errorf("parse %s: %w", passwordKDFKey, err)
	}
	salt, err := decodeHex(kdf.Salt)
	if err != nil || len(salt) == 0 {
		return nil, 0, "", errors.New("invalid password salt")
	}
	iterations, params := kdf.Iterations, vault.ParamsRecorded
	if iterations == 0 {
		iterations, params = defaultPasswordIterations, vault.ParamsDefault
	}
	if iterations < 0 {
		return nil, 0, "", fmt.Errorf("password iteration count %d is negative", iterations)
	}
	return salt, iterations, params, nil
}

func parseBrowserVault(entries map[string]json.RawMessage) (passworder.Vault, vault.ParamSource, error) {
	raw, err := requiredEntry(entries, vaultKey)
	if err != nil {
		return passworder.Vault{}, "", err
	}
	cipher, err := passworder.Parse(raw)
	if err != nil {
		return passworder.Vault{}, "", fmt.Errorf("%s: %w", vaultKey, err)
	}
	// Newer Trust Wallet records the trust:vault PBKDF2 cost in keyMetadata; drive the key with the recorded
	// count, and fall back to the one the extension used before it recorded any.
	if cipher.Iterations != 0 {
		return cipher, vault.ParamsRecorded, nil
	}
	cipher.Iterations = vaultIterations
	return cipher, vault.ParamsAssumed, nil
}

// parseWalletLists returns each list's StoredKey IDs by list key; a bundle holds at least one list.
func parseWalletLists(entries map[string]json.RawMessage) (map[string][]string, error) {
	walletLists := make(map[string][]string)
	for key, value := range entries {
		if !strings.HasPrefix(key, walletListPrefix) {
			continue
		}
		decoded, err := storedjson.Unquote(value)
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
		return nil, fmt.Errorf("vault holds no %s entry", walletListPrefix)
	}
	return walletLists, nil
}

// parseStoredKeys parses every StoredKey a wallet list names; at least one must hold a mnemonic.
func parseStoredKeys(entries map[string]json.RawMessage, walletLists map[string][]string) (map[string]storedKey, error) {
	storedKeys := make(map[string]storedKey)
	hasMnemonic := false
	for _, id := range everyWalletID(walletLists) {
		value, ok := entries[id]
		if !ok {
			return nil, fmt.Errorf("wallet %q has no StoredKey entry", id)
		}
		decoded, err := storedjson.Unquote(value)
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

func requiredEntry(entries map[string]json.RawMessage, key string) ([]byte, error) {
	value, ok := entries[key]
	if !ok {
		return nil, fmt.Errorf("vault is missing %s", key)
	}
	decoded, err := storedjson.Unquote(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return decoded, nil
}

func decodeHex(value string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(value, "0x"))
}

// Describe reports the unlock secret the password derives, the vault it opens, and each StoredKey, in that order.
func (v parsedVault) Describe() vault.Description {
	layers := []vault.Layer{
		{
			Name: "unlock_secret",
			KDF: vault.KDF{
				Algorithm: vault.PBKDF2SHA512, Iterations: v.passwordIterations,
				SaltBytes: len(v.passwordSalt), KeyBytes: passwordKeyBytes, Params: v.passwordParams,
			},
		},
		v.cipher.Layer("vault", v.vaultParams),
	}
	details := walletDetails{WalletLists: len(v.walletLists)}
	for _, id := range slices.Sorted(maps.Keys(v.storedKeys)) {
		key := v.storedKeys[id]
		layers = append(layers, key.layer())
		details.StoredKeys = append(details.StoredKeys, storedKeyInfo{ID: id, Type: key.keyType})
	}
	return vault.Description{Authentication: v.authentication, Layers: layers, Details: details}
}
