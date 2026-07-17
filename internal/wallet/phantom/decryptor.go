package phantom

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

var ErrPasswordMismatch = errors.New("password did not decrypt Phantom encryption key")

type DecryptedSeed struct {
	SeedIdentifier string
	Plaintext      []byte
}

func Decrypt(parsed ParsedVault, password string) (DecryptedSeed, error) {
	masterKey, err := openEncryptedText(parsed.EncryptionKey, []byte(password))
	if err != nil {
		return DecryptedSeed{}, ErrPasswordMismatch
	}
	if len(masterKey) != derivedKeyBytes {
		return DecryptedSeed{}, fmt.Errorf("decrypted Phantom master key has length %d, want %d", len(masterKey), derivedKeyBytes)
	}
	plaintext, err := openEncryptedText(parsed.Seed, masterKey)
	if err != nil {
		return DecryptedSeed{}, fmt.Errorf("authenticate Phantom seed record: %w", err)
	}
	return DecryptedSeed{SeedIdentifier: parsed.SeedIdentifier, Plaintext: plaintext}, nil
}

func openEncryptedText(value encryptedText, password []byte) ([]byte, error) {
	salt, err := decodeBase58(value.Salt)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := decodeBase58(value.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := decodeBase58(value.Encrypted)
	if err != nil {
		return nil, err
	}
	derivedKey, err := scrypt.Key(password, salt, scryptN, scryptR, scryptP, derivedKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive Phantom encryption key: %w", err)
	}
	var key [32]byte
	copy(key[:], derivedKey)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, &key)
	if !ok {
		return nil, fmt.Errorf("XSalsa20-Poly1305 authentication failed")
	}
	return plaintext, nil
}
