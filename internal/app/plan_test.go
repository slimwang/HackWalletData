package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/wallet"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
)

// extractionNames lists extractions as profile/wallet: storage, since a wallet carries functions DeepEqual cannot compare.
func extractionNames(extractions []plannedExtraction) []string {
	names := make([]string, len(extractions))
	for i, extraction := range extractions {
		names[i] = extraction.Profile.Name + "/" + extraction.Wallet.Name + ": " + extraction.StorageRelativePath
	}
	return names
}

func lookupWallet(t *testing.T, name string) wallet.Wallet {
	t.Helper()
	found, ok := wallet.Lookup(name)
	require.True(t, ok)
	return found
}

func TestPlanExtractions(t *testing.T) {
	dir := chromeDir(t, newUserDataDir(t), "Default")

	extractions, skipped := planExtractions(dir, wallet.All())

	assert.Equal(t, []string{
		"Default/binance: Default/Local Extension Settings/" + binance.ExtensionID,
		"Default/metamask: Default/Local Extension Settings/" + metamask.ExtensionID,
	}, extractionNames(extractions))
	require.Len(t, skipped, 4)
	require.ErrorContains(t, skipped[1].Err, "storage holds no LevelDB files")
	skipped[1].Err = nil
	result := func(walletName string, outcome Outcome) Result {
		return Result{Browser: "chrome", Profile: "Default", Wallet: walletName, Outcome: outcome}
	}
	// Each profile's skipped wallets come in registry order.
	assert.Equal(t, []Result{
		result("coinbase", OutcomeAbsent), result("okx", OutcomeError), result("phantom", OutcomeAbsent), result("trust", OutcomeAbsent),
	}, skipped)
}

func TestPlanExtractionsPlansOnlySelectedWallets(t *testing.T) {
	dir := chromeDir(t, newUserDataDir(t), "Default")

	extractions, skipped := planExtractions(dir, []wallet.Wallet{lookupWallet(t, "metamask")})

	assert.Equal(t, []string{"Default/metamask: Default/Local Extension Settings/" + metamask.ExtensionID}, extractionNames(extractions))
	assert.Empty(t, skipped)
}

func TestPlanExtractionsReportsAWalletWithoutStorageAsAbsent(t *testing.T) {
	dir := chromeDir(t, newUserDataDir(t), "Default")

	extractions, skipped := planExtractions(dir, []wallet.Wallet{lookupWallet(t, "phantom")})

	assert.Empty(t, extractions)
	assert.Equal(t, []Result{{Browser: "chrome", Profile: "Default", Wallet: "phantom", Outcome: OutcomeAbsent}}, skipped)
}
