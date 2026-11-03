package trust

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/mnemonic"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

// vaultState is the decrypted trust:vault: which wallet list holds this vault's StoredKeys.
type vaultState struct {
	VaultID      string `json:"vaultId"`
	WalletIDsKey string `json:"walletIdsKey"`
}

// Unlock opens trust:vault with the unlock secret the password derives, then each mnemonic StoredKey it lists.
func (v parsedVault) Unlock(password string) ([]string, error) {
	if v.authentication == vault.AuthenticationWebAuthnPlatform {
		// Trust Wallet decrypts passkey:vault with a password derived from the WebAuthn userHandle, which the
		// extension's storage does not keep.
		return nil, &vault.UnsupportedAuthenticationError{Method: vault.AuthenticationWebAuthnPlatform}
	}
	unlockSecret, err := deriveUnlockSecret(password, v.passwordSalt, v.passwordIterations)
	if err != nil {
		return nil, err
	}
	walletIDs, err := v.walletIDs(unlockSecret)
	if err != nil {
		return nil, err
	}
	phrases, err := v.storedKeyPhrases(password, unlockSecret, walletIDs)
	if err != nil {
		return nil, err
	}
	return mnemonic.Valid(phrases)
}

// deriveUnlockSecret mirrors Wallet Core: Trust Wallet names the length BIT_KEY_LEN, but the binding reads it as
// bytes, so the secret is 512 bytes of PBKDF2-SHA512, hex-encoded with a 0x prefix.
func deriveUnlockSecret(password string, salt []byte, iterations int) (string, error) {
	derived, err := pbkdf2.Key(sha512.New, password, salt, iterations, passwordKeyBytes)
	if err != nil {
		return "", fmt.Errorf("derive unlock secret: %w", err)
	}
	defer clear(derived)
	return "0x" + hex.EncodeToString(derived), nil
}

// walletIDs opens trust:vault and returns the StoredKey IDs of the wallet list it names.
func (v parsedVault) walletIDs(unlockSecret string) ([]string, error) {
	plaintext, err := v.cipher.Open(unlockSecret)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	var state vaultState
	if err := json.Unmarshal(plaintext, &state); err != nil {
		return nil, fmt.Errorf("parse decrypted vault state: %w", err)
	}
	if state.VaultID == "" || state.WalletIDsKey != walletListPrefix+state.VaultID {
		return nil, errors.New("decrypted vault identity is invalid")
	}
	if ids, ok := v.walletLists[state.WalletIDsKey]; ok {
		return ids, nil
	}
	// Deleting a wallet and re-importing advances trust:vaultId while the live wallet list stays under the
	// previous id, so a real profile can name a list that was never written. Every StoredKey still present is
	// tried instead; each one's MAC decides whether this password opens it.
	ids := everyWalletID(v.walletLists)
	if len(ids) == 0 {
		return nil, fmt.Errorf("decrypted vault names missing wallet list %q", state.WalletIDsKey)
	}
	return ids, nil
}

// storedKeyPhrases decrypts each mnemonic StoredKey in walletIDs. Trust Wallet raised the vault's iteration count
// to 210000 while Wallet Core still encrypts StoredKeys under the 20000-iteration secret, so one profile can carry
// both; the MAC decides which applies and cannot accept the wrong one. The fallback is derived only on demand.
func (v parsedVault) storedKeyPhrases(password, unlockSecret string, walletIDs []string) ([]string, error) {
	secret, legacySecret := unlockSecret, ""
	var phrases []string
	for _, id := range walletIDs {
		key, ok := v.storedKeys[id]
		if !ok {
			return nil, fmt.Errorf("wallet list names missing StoredKey %q", id)
		}
		if !key.holdsMnemonic() {
			continue
		}
		plaintext, err := key.decrypt(secret)
		if errors.Is(err, errStoredKeyMAC) && v.passwordIterations != defaultPasswordIterations {
			if legacySecret == "" {
				if legacySecret, err = deriveUnlockSecret(password, v.passwordSalt, defaultPasswordIterations); err != nil {
					return nil, err
				}
			}
			if plaintext, err = key.decrypt(legacySecret); err == nil {
				secret = legacySecret
			}
		}
		if err != nil {
			return nil, err
		}
		phrases = append(phrases, string(plaintext))
		clear(plaintext)
	}
	return phrases, nil
}
