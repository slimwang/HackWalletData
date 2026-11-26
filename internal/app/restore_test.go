package app

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/export"
	"github.com/slimwang/hackwalletdata/internal/recovery"
	"github.com/slimwang/hackwalletdata/internal/wallet"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallettest"
)

// writeTestBundle holds one MetaMask vault per password, each in its own profile.
func writeTestBundle(t *testing.T, passwords ...string) string {
	t.Helper()
	var records []bundle.Record
	for i, password := range passwords {
		record, err := bundle.NewRecord(bundle.Record{
			Wallet: metamask.Name, Browser: "chrome", Profile: fmt.Sprintf("Profile %d", i+1), Format: metamask.Format,
			RawVault: wallettest.KeyringVault(t, password, wallettest.Keyrings(t, "HD Key Tree", wallettest.Mnemonic), 1000),
		})
		require.NoError(t, err)
		records = append(records, record)
	}
	bundlePath := filepath.Join(t.TempDir(), "case.hwd")
	require.NoError(t, bundle.Write(bundlePath, bundle.New("test", records, nil)))
	return bundlePath
}

func restoreOptions(t *testing.T, bundlePath string, candidates ...string) RestoreOptions {
	t.Helper()
	return RestoreOptions{
		BundlePath: bundlePath, Wallets: wallet.All(), Format: export.JSON,
		OutputDir: filepath.Join(t.TempDir(), "results"), Candidates: candidates,
	}
}

func TestValidateRestore(t *testing.T) {
	options, err := ValidateRestore(RestoreFlags{BundlePath: "case.hwd", Wallet: "trust,metamask", Format: "CSV", OutputDir: "out", Workers: 2})

	require.NoError(t, err)
	assert.Equal(t, "case.hwd", options.BundlePath)
	assert.Equal(t, export.CSV, options.Format)
	assert.Equal(t, "out", options.OutputDir)
	assert.Equal(t, 2, options.Workers)
	require.Len(t, options.Wallets, 2)
	assert.Equal(t, "metamask", options.Wallets[0].Name, "wallets keep registry order")
}

// A result file restore would refuse at the end is refused before any candidate is tried.
func TestValidateRestoreRefusesAnExistingResultFile(t *testing.T) {
	dir := t.TempDir()
	resultPath := filepath.Join(dir, "mnemonic.csv")
	require.NoError(t, os.WriteFile(resultPath, nil, 0o600))

	_, err := ValidateRestore(RestoreFlags{BundlePath: "case.hwd", Format: "csv", OutputDir: dir})
	require.EqualError(t, err, "output file already exists: "+resultPath)

	_, err = ValidateRestore(RestoreFlags{BundlePath: "case.hwd", Format: "json", OutputDir: dir})
	require.NoError(t, err, "only the file the format writes is checked")
}

func TestRestoreReportsEveryVaultAndWritesWhatItRecovered(t *testing.T) {
	options := restoreOptions(t, writeTestBundle(t, "first", "second"), "first")

	summary, err := Restore(context.Background(), options)

	require.NoError(t, err)
	require.Len(t, summary.Vaults, 2)
	assert.Equal(t, []string{wallettest.Mnemonic}, summary.Vaults[0].Mnemonics)
	require.ErrorIs(t, summary.Vaults[1].Err, recovery.ErrNoCandidateMatched)
	assert.Equal(t, 1, summary.Recovered())
	data, err := os.ReadFile(filepath.Join(options.OutputDir, "mnemonic.json"))
	require.NoError(t, err)
	assert.Contains(t, string(data), summary.Vaults[0].Record.ID)
	assert.NotContains(t, string(data), summary.Vaults[1].Record.ID)
}

func TestRestoreWritesNothingWithoutAMnemonic(t *testing.T) {
	options := restoreOptions(t, writeTestBundle(t, "first"), "wrong")

	summary, err := Restore(context.Background(), options)

	require.EqualError(t, err, "no mnemonic was recovered")
	require.Len(t, summary.Vaults, 1, "the summary still says why")
	_, statErr := os.Stat(options.OutputDir)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestRestoreNamesTheWalletsABundleHolds(t *testing.T) {
	options := restoreOptions(t, writeTestBundle(t, "first"), "first")
	trust, ok := wallet.Lookup("trust")
	require.True(t, ok)
	options.Wallets = []wallet.Wallet{trust}

	_, err := Restore(context.Background(), options)

	require.EqualError(t, err, "bundle holds no vault for the selected wallets (have: metamask)")
}

func TestRestoreStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Restore(ctx, restoreOptions(t, writeTestBundle(t, "first"), "first"))

	require.ErrorIs(t, err, context.Canceled)
}

// A raw vault records its own key derivation cost, so restore refuses a crafted one before deriving anything.
func TestRestoreRefusesAVaultWhoseKDFCostIsOutOfBounds(t *testing.T) {
	var crafted map[string]any
	require.NoError(t, json.Unmarshal(wallettest.KeyringVault(t, "password", wallettest.Keyrings(t, "HD Key Tree", wallettest.Mnemonic), 1000), &crafted))
	crafted["keyMetadata"] = map[string]any{"algorithm": "PBKDF2", "params": map[string]any{"iterations": 2_000_000_000}}
	record, err := bundle.NewRecord(bundle.Record{
		Wallet: metamask.Name, Browser: "chrome", Profile: "Default", Format: metamask.Format, RawVault: wallettest.JSON(t, crafted),
	})
	require.NoError(t, err)
	bundlePath := filepath.Join(t.TempDir(), "crafted.hwd")
	require.NoError(t, bundle.Write(bundlePath, bundle.New("test", []bundle.Record{record}, nil)))

	summary, err := Restore(t.Context(), restoreOptions(t, bundlePath, "password"))

	require.EqualError(t, err, "no mnemonic was recovered")
	require.Len(t, summary.Vaults, 1)
	require.ErrorIs(t, summary.Vaults[0].Err, recovery.ErrCostOutOfBounds)
	assert.ErrorContains(t, summary.Vaults[0].Err, "2000000000 PBKDF2 iterations")
}
