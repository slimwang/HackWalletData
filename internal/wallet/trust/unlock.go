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

type vaultState struct {
	VaultID      string `json:"vaultId"`
	WalletIDsKey string `json:"walletIdsKey"`
}

func (v parsedVault) Unlock(password string) ([]string, error) {
	if v.authentication == vault.AuthenticationWebAuthnPlatform {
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

func deriveUnlockSecret(password string, salt []byte, iterations int) (string, error) {
	derived, err := pbkdf2.Key(sha512.New, password, salt, iterations, passwordKeyBytes)
	if err != nil {
		return "", fmt.Errorf("derive unlock secret: %w", err)
	}
	defer clear(derived)
	return "0x" + hex.EncodeToString(derived), nil
}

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
	ids := everyWalletID(v.walletLists)
	if len(ids) == 0 {
		return nil, fmt.Errorf("decrypted vault names missing wallet list %q", state.WalletIDsKey)
	}
	return ids, nil
}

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
