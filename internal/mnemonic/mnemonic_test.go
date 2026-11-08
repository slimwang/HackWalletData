package mnemonic

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Public BIP-39 test vectors; neither has ever held funds.
const (
	abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	legal   = "legal winner thank year wave sausage worth useful legal winner thank yellow"
)

func TestValidNormalizesAndDeduplicatesInOrder(t *testing.T) {
	got, err := Valid([]string{
		"  " + legal + "\n",
		"not a mnemonic",
		"",
		"abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon\tabout",
		legal,
	})

	require.NoError(t, err)
	assert.Equal(t, []string{legal, abandon}, got)
}

func TestValidRejectsABadChecksum(t *testing.T) {
	_, err := Valid([]string{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"})

	require.ErrorIs(t, err, ErrNotFound)
}

func TestValidRejectsNoCandidates(t *testing.T) {
	_, err := Valid(nil)

	require.ErrorIs(t, err, ErrNotFound)
}
