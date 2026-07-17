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

	"github.com/slimwang/HackWalletData/internal/wallet"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

var ErrPasswordMismatch = errors.New("password did not decrypt Trust Wallet Vault")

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
	if parsed.Authentication == wallet.AuthenticationWebAuthnPlatform {
		// Trust Wallet 2.91.2 decrypts passkey:vault with a password derived
		// from the WebAuthn response.userHandle. The extension LevelDB stores
		// the encrypted bridge and its PBKDF2 salt, but not that userHandle.
		return DecryptedState{}, &wallet.UnsupportedAuthenticationError{
			Method: wallet.AuthenticationWebAuthnPlatform,
		}
	}
	unlockSecret := deriveUnlockSecret(password, parsed.PasswordSalt)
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
		return DecryptedState{}, fmt.Errorf("invalid decrypted Trust Wallet Vault identity")
	}
	walletIDs, ok := parsed.WalletLists[state.WalletIDsKey]
	if !ok {
		return DecryptedState{}, fmt.Errorf("decrypted Trust Wallet Vault references missing wallet list %q", state.WalletIDsKey)
	}

	result := DecryptedState{}
	for _, id := range walletIDs {
		key, ok := parsed.StoredKeys[id]
		if !ok {
			return DecryptedState{}, fmt.Errorf("Trust Wallet wallet list references missing StoredKey %q", id)
		}
		if key.Type != "mnemonic" {
			continue
		}
		decrypted, err := decryptStoredKey(key, unlockSecret)
		if err != nil {
			return DecryptedState{}, err
		}
		result.StoredKeys = append(result.StoredKeys, DecryptedStoredKey{ID: id, Type: key.Type, Plaintext: decrypted})
	}
	if len(result.StoredKeys) == 0 {
		return DecryptedState{}, fmt.Errorf("decrypted Trust Wallet Vault contains no mnemonic StoredKey")
	}
	return result, nil
}

func deriveUnlockSecret(password string, salt []byte) string {
	// Trust Wallet 2.91.2 names this constant BIT_KEY_LEN, but Wallet Core's
	// PBKDF2 binding interprets it as dkLen bytes. The compatible output is
	// therefore 512 bytes, encoded by Wallet Core HexCoding with a 0x prefix.
	derived := pbkdf2.Key([]byte(password), salt, passwordIterations, passwordKeyBytes, sha512.New)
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
		return nil, fmt.Errorf("Trust Wallet StoredKey %q MAC verification failed", key.ID)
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
