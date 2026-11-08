package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
)

func outcomes(summary Summary) map[string]Outcome {
	byWallet := make(map[string]Outcome, len(summary.Results))
	for _, result := range summary.Results {
		byWallet[result.Wallet] = result.Outcome
	}
	return byWallet
}

func archiveOptions(t *testing.T, userDataDir string) ArchiveOptions {
	t.Helper()
	return ArchiveOptions{
		Browsers:    []browser.Browser{chrome(t)},
		Wallets:     wallet.All(),
		UserDataDir: userDataDir,
		Output:      filepath.Join(t.TempDir(), "case.hwd"),
	}
}

func TestArchiveWritesTheBundleAndReportsEveryWallet(t *testing.T) {
	options := archiveOptions(t, newUserDataDir(t))

	summary, err := Archive(context.Background(), options, "test")

	_, ok := errors.AsType[*PartialError](err)
	require.True(t, ok, "OKX storage that is not LevelDB must make the bundle partial: %v", err)
	require.EqualError(t, err, "1 extraction(s) failed or partial; see the summary")
	assert.Equal(t, map[string]Outcome{
		"binance": OutcomeAbsent, "coinbase": OutcomeAbsent, "metamask": OutcomeOK,
		"okx": OutcomeError, "phantom": OutcomeAbsent, "trust": OutcomeAbsent,
	}, outcomes(summary))

	written, err := bundle.Read(options.Output)
	require.NoError(t, err)
	require.Len(t, written.Vaults, 1)
	assert.Equal(t, "metamask", written.Vaults[0].Wallet)
	assert.Equal(t, "chrome", written.Vaults[0].Browser)
	assert.Equal(t, "Default", written.Vaults[0].Profile)
	assert.Equal(t, summary.rows(), written.Summary, "the bundle keeps the summary archive printed")
	rows := make(map[string]bundle.SummaryRow, len(written.Summary))
	for _, row := range written.Summary {
		rows[row.Wallet] = row
	}
	assert.Equal(t, bundle.SummaryRow{Browser: "chrome", Profile: "Default", Wallet: "metamask", Outcome: "ok", Vaults: 1}, rows["metamask"])
	assert.Equal(t, "error", rows["okx"].Outcome)
	assert.Contains(t, rows["okx"].Detail, "storage holds no LevelDB files")
	assert.Equal(t, "absent", rows["binance"].Outcome)
	assert.Contains(t, rows["binance"].Detail, vault.ErrNotFound.Error())
}

func TestArchiveWritesNoBundleWithoutAVault(t *testing.T) {
	base := t.TempDir()
	writeLevelDB(t, extensionSettings(base, binance.ExtensionID), map[string]string{"unrelated": "{}"})
	options := archiveOptions(t, base)

	summary, err := Archive(context.Background(), options, "test")

	require.EqualError(t, err, "no supported wallet vault was extracted")
	require.Len(t, summary.Results, 6)
	_, statErr := os.Stat(options.Output)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestArchiveReportsAUserDataDirWithoutWalletStorage(t *testing.T) {
	options := archiveOptions(t, t.TempDir())

	summary, err := Archive(context.Background(), options, "test")

	require.EqualError(t, err, "no wallet extension storage found")
	assert.Empty(t, summary.Results)
}

func TestArchiveStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Archive(ctx, archiveOptions(t, newUserDataDir(t)), "test")

	require.ErrorIs(t, err, context.Canceled)
}

func TestOutcomeOf(t *testing.T) {
	noVault := fmt.Errorf("%w: no seed record", vault.ErrNotFound)
	skippedSeed := errors.New(`seed "x": unsupported`)
	for _, testCase := range []struct {
		name    string
		vaults  int
		skipped []error
		err     error
		want    Outcome
		wantErr error
	}{
		{"vault", 1, nil, nil, OutcomeOK, nil},
		{"vault beside a skipped record", 1, []error{skippedSeed}, nil, OutcomePartial, nil},
		{"skipped records alone", 0, []error{skippedSeed}, nil, OutcomeError, skippedSeed},
		{"no vault", 0, nil, noVault, OutcomeAbsent, noVault},
		{"no vault after skipped records", 0, []error{skippedSeed}, noVault, OutcomeError, noVault},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got, gotErr := outcomeOf(testCase.vaults, testCase.skipped, testCase.err)
			assert.Equal(t, testCase.want, got)
			assert.Equal(t, testCase.wantErr, gotErr)
		})
	}
}

// The bundle keeps an error's text, never a code for it; skipped records keep theirs beside the outcome.
func TestSummaryRows(t *testing.T) {
	summary := Summary{Results: []Result{
		{Browser: "chrome", Outcome: OutcomeError, Err: errors.New("permission denied")},
		{
			Browser: "chrome", Profile: "Default", Wallet: "trust",
			Outcome: OutcomePartial, Vaults: 1, Skipped: []error{errors.New(`StoredKey "x" is not valid JSON`)},
		},
	}}

	assert.Equal(t, []bundle.SummaryRow{
		{Browser: "chrome", Outcome: "error", Detail: "permission denied"},
		{Browser: "chrome", Profile: "Default", Wallet: "trust", Outcome: "partial", Vaults: 1, Skipped: []string{`StoredKey "x" is not valid JSON`}},
	}, summary.rows())
}
