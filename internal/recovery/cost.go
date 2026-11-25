package recovery

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// ErrCostOutOfBounds reports a vault whose key derivation costs more than this build will pay per candidate. A raw
// vault records its own cost parameters, so a crafted bundle could otherwise stall every worker or exhaust memory.
var ErrCostOutOfBounds = errors.New("key derivation cost out of bounds")

// Each bound sits far above the costliest derivations in the labs, Trust's unlock secret (210000 PBKDF2-SHA512
// iterations over 8 blocks) and its scrypt N=16384, r=8, p=4, and far below what would stall a machine on every
// candidate.
const (
	maxPBKDF2Blocks = 10_000_000 // iterations × the hash blocks one key takes
	maxScryptMemory = 1 << 30    // bytes; scrypt holds 128·N·r of them
	maxScryptBlocks = 1 << 24    // N·r·p
	maxKeyBytes     = 1024
)

// checkCost bounds every key derivation the description reports, which is every derivation Unlock performs.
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

// checkScrypt orders its comparisons so that no product can overflow.
func checkScrypt(n, r, p int) error { //nolint:varnamelen // n, r, and p are scrypt's own parameter names
	if n < 2 || r < 1 || p < 1 || n > maxScryptBlocks/r || 128*n*r > maxScryptMemory || n*r > maxScryptBlocks/p {
		return fmt.Errorf("scrypt N=%d, r=%d, p=%d", n, r, p)
	}
	return nil
}
