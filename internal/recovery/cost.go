package recovery

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

var ErrCostOutOfBounds = errors.New("key derivation cost out of bounds")

const (
	maxPBKDF2Blocks = 10_000_000
	maxScryptMemory = 1 << 30
	maxScryptBlocks = 1 << 24
	maxKeyBytes     = 1024
)

func checkCost(description vault.Description) error {
	for _, layer := range description.Layers {
		if err := checkKDF(layer.KDF); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrCostOutOfBounds, layer.Name, err)
		}
	}
	return nil
}

func checkKDF(kdf vault.KDF) error {
	if kdf.KeyBytes < 1 || kdf.KeyBytes > maxKeyBytes {
		return fmt.Errorf("%d-byte key", kdf.KeyBytes)
	}
	switch kdf.Algorithm {
	case vault.PBKDF2SHA256:
		return checkPBKDF2(kdf.Iterations, kdf.KeyBytes, sha256.Size)
	case vault.PBKDF2SHA512:
		return checkPBKDF2(kdf.Iterations, kdf.KeyBytes, sha512.Size)
	case vault.Scrypt:
		return checkScrypt(kdf.N, kdf.R, kdf.P)
	default:
		return fmt.Errorf("unknown key derivation %q", kdf.Algorithm)
	}
}

func checkPBKDF2(iterations, keyBytes, hashBytes int) error {
	blocks := (keyBytes + hashBytes - 1) / hashBytes
	if iterations < 1 || iterations > maxPBKDF2Blocks/blocks {
		return fmt.Errorf("%d PBKDF2 iterations for a %d-byte key", iterations, keyBytes)
	}
	return nil
}

func checkScrypt(n, r, p int) error { //nolint:varnamelen // n, r, and p are scrypt's own parameter names
	if n < 2 || r < 1 || p < 1 || n > maxScryptBlocks/r || 128*n*r > maxScryptMemory || n*r > maxScryptBlocks/p {
		return fmt.Errorf("scrypt N=%d, r=%d, p=%d", n, r, p)
	}
	return nil
}
