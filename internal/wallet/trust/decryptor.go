package trust

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/slimwang/HackWalletData/internal/types"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

var ErrPasswordMismatch = errors.New("password did not decrypt Trust Wallet Vault")

// errStoredKeyMAC reports a StoredKey whose MAC rejects the derived key, which
// is how a wrong unlock secret surfaces at the Wallet Core layer.
var errStoredKeyMAC = errors.New("Trust Wallet StoredKey MAC verification failed")

type DecryptedState struct {
	StoredKeys []DecryptedStoredKey
}

type DecryptedStoredKey struct {
	ID        string
	Type      string
	Plaintext []byte
}

type vaultState struct {
	VaultID      string `json:"vaultId"`
	WalletIDsKey string `json:"walletIdsKey"`
}

func Decrypt(parsed ParsedVault, password string) (DecryptedState, error) {
	if parsed.Authentication == types.AuthenticationWebAuthnPlatform {
		// Trust Wallet 2.91.2 decrypts passkey:vault with a password derived
		// from the WebAuthn response.userHandle. The extension LevelDB stores
		// the encrypted bridge and its PBKDF2 salt, but not that userHandle.
		return DecryptedState{}, &types.UnsupportedAuthenticationError{
			Method: types.AuthenticationWebAuthnPlatform,
		}
	}
	unlockSecret := deriveUnlockSecret(password, parsed.PasswordSalt, parsed.PasswordIterations)
	vaultKey := pbkdf2.Key([]byte(unlockSecret), parsed.VaultSalt, vaultIterations, 32, sha256.New)
	defer clearBytes(vaultKey)

	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize Trust Wallet Vault AES: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(parsed.VaultIV))
	if err != nil {
		return DecryptedState{}, fmt.Errorf("initialize Trust Wallet Vault AES-GCM: %w", err)
	}
	plaintext, err := gcm.Open(nil, parsed.VaultIV, parsed.VaultData, nil)
	if err != nil {
		return DecryptedState{}, ErrPasswordMismatch
	}
	defer clearBytes(plaintext)

	var state vaultState
	if err := json.Unmarshal(plaintext, &state); err != nil {
		return DecryptedState{}, fmt.Errorf("invalid decrypted Trust Wallet Vault state: %w", err)
	}
	if state.VaultID == "" || state.WalletIDsKey != WalletIDsKeyPrefix+state.VaultID {
		return DecryptedState{}, errors.New("invalid decrypted Trust Wallet Vault identity")
	}
	walletIDs, ok := parsed.WalletLists[state.WalletIDsKey]
	if !ok {
		// Deleting a wallet and re-importing advances trust:vaultId while the
		// live wallet list stays under the previous id, so a real profile can
		// hold a Vault naming a list that was never written. Recovering every
		// StoredKey still present beats discarding the profile; each one's MAC
		// decides whether this password actually opens it.
		walletIDs = everyWalletID(parsed.WalletLists)
		if len(walletIDs) == 0 {
			return DecryptedState{}, fmt.Errorf("decrypted Trust Wallet Vault references missing wallet list %q", state.WalletIDsKey)
		}
	}

	// Trust Wallet raised the Vault iteration count to 210000 while Wallet Core
	// still encrypts StoredKeys under the 20000-iteration secret, so one profile
	// can carry both. The MAC decides which applies; it cannot accept the wrong
	// one. Deriving the fallback is deferred because it is pure cost otherwise.
	storedKeySecret := unlockSecret
	legacySecret := ""
	result := DecryptedState{}
	for _, id := range walletIDs {
		key, ok := parsed.StoredKeys[id]
		if !ok {
			return DecryptedState{}, fmt.Errorf("Trust Wallet wallet list references missing StoredKey %q", id)
		}
		if key.Type != "mnemonic" {
			continue
		}
		decrypted, err := decryptStoredKey(key, storedKeySecret)
		if errors.Is(err, errStoredKeyMAC) && parsed.PasswordIterations != defaultPasswordIterations {
			if legacySecret == "" {
				legacySecret = deriveUnlockSecret(password, parsed.PasswordSalt, defaultPasswordIterations)
			}
			if decrypted, err = decryptStoredKey(key, legacySecret); err == nil {
				storedKeySecret = legacySecret
			}
		}
		if err != nil {
			return DecryptedState{}, err
		}
		result.StoredKeys = append(result.StoredKeys, DecryptedStoredKey{ID: id, Type: key.Type, Plaintext: decrypted})
	}
	if len(result.StoredKeys) == 0 {
		return DecryptedState{}, errors.New("decrypted Trust Wallet Vault contains no mnemonic StoredKey")
	}
	return result, nil
}

// everyWalletID returns the StoredKey IDs of all wallet lists, deduplicated and
// ordered so a recovery result does not depend on map iteration order.
func everyWalletID(walletLists map[string][]string) []string {
	seen := make(map[string]struct{})
	var ids []string
	for _, key := range slices.Sorted(maps.Keys(walletLists)) {
		for _, id := range walletLists[key] {
			if _, exists := seen[id]; exists {
				continue
			}
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	return ids
}

func deriveUnlockSecret(password string, salt []byte, iterations int) string {
	// Trust Wallet 2.91.2 names this constant BIT_KEY_LEN, but Wallet Core's
	// PBKDF2 binding interprets it as dkLen bytes. The compatible output is
	// therefore 512 bytes, encoded by Wallet Core HexCoding with a 0x prefix.
	derived := pbkdf2.Key([]byte(password), salt, iterations, passwordKeyBytes, sha512.New)
	defer clearBytes(derived)
	return "0x" + hex.EncodeToString(derived)
}

func decryptStoredKey(key ParsedStoredKey, password string) ([]byte, error) {
	derived, err := scrypt.Key([]byte(password), key.Salt, key.N, key.R, key.P, key.DKLen)
	if err != nil {
		return nil, fmt.Errorf("derive Trust Wallet StoredKey %q key: %w", key.ID, err)
	}
	defer clearBytes(derived)
	if len(derived) < 16 {
		return nil, fmt.Errorf("Trust Wallet StoredKey %q derived key is too short", key.ID)
	}

	hash := sha3.NewLegacyKeccak256()
	_, _ = hash.Write(derived[len(derived)-16:])
	_, _ = hash.Write(key.Ciphertext)
	if subtle.ConstantTimeCompare(hash.Sum(nil), key.MAC) != 1 {
		return nil, fmt.Errorf("%w: StoredKey %q", errStoredKeyMAC, key.ID)
	}
	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		return nil, fmt.Errorf("initialize Trust Wallet StoredKey %q AES: %w", key.ID, err)
	}
	plaintext := make([]byte, len(key.Ciphertext))
	cipher.NewCTR(block, key.IV).XORKeyStream(plaintext, key.Ciphertext)
	return plaintext, nil
}

func clearBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
