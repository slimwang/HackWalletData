package trust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	fixturePassword = "TrustWalletP@ssW0rd"
	fixtureMnemonic = "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
)

func loadFixture(t *testing.T, name string) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "trust", name))
	require.NoError(t, err)
	return raw
}

// A profile where a wallet was deleted and re-imported: trust:vaultId advanced
// but the live wallet list stayed under the previous id, so the decrypted Vault
// names a record that was never written. Captured from a real Trust Wallet
// profile; see testdata/README.md.
func TestRecoverDeletedAndReimportedProfile(t *testing.T) {
	v := parseTestVault(t, loadFixture(t, "deleted-and-reimported.json"))
	assert.Equal(t, 210000, v.passwordIterations, "the captured profile records 210000")

	got, err := v.Unlock(fixturePassword)

	require.NoError(t, err, "the captured profile did not unlock")
	assert.Equal(t, []string{fixtureMnemonic}, got)
	_, err = v.Unlock("wrong-password")
	require.ErrorIs(t, err, vault.ErrCandidateRejected, "the wallet-list fallback must not weaken password rejection")
}
