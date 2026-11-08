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

func TestExecuteWritesTheBundleAndReportsEveryWallet(t *testing.T) {
	base := newUserDataDir(t)
	output := filepath.Join(t.TempDir(), "case.hwd")
	options := Options{Browser: "chrome", ProfilePath: base, Wallets: wallet.All(), Output: output}

	summary, err := Execute(context.Background(), NewPlan(Discover(options), options), options, "test")

	_, ok := errors.AsType[PartialError](err)
	require.True(t, ok, "OKX storage that is not LevelDB must make the bundle partial: %v", err)
	require.EqualError(t, err, "1 extraction(s) failed or partial; see the summary")
	assert.Equal(t, map[string]Outcome{
		"binance": OutcomeAbsent, "coinbase": OutcomeAbsent, "metamask": OutcomeOK,
		"okx": OutcomeError, "phantom": OutcomeAbsent, "trust": OutcomeAbsent,
	}, outcomes(summary))

	written, err := bundle.Read(output)
	require.NoError(t, err)
	require.Len(t, written.Vaults, 1)
	assert.Equal(t, "metamask", written.Vaults[0].Wallet)
	assert.Equal(t, "chrome", written.Vaults[0].Browser)
	assert.Equal(t, "Default", written.Vaults[0].Profile)
	assert.Equal(t, summary.rows(), written.Summary, "the bundle keeps the summary archive printed")
	rows := make(map[string]bundle.Row, len(written.Summary))
	for _, row := range written.Summary {
		rows[row.Wallet] = row
	}
	assert.Equal(t, bundle.Row{Browser: "chrome", Profile: "Default", Wallet: "metamask", Outcome: "ok", Vaults: 1}, rows["metamask"])
	assert.Equal(t, "error", rows["okx"].Outcome)
	assert.Contains(t, rows["okx"].Detail, "storage holds no LevelDB files")
	assert.Equal(t, "absent", rows["binance"].Outcome)
	assert.Contains(t, rows["binance"].Detail, vault.ErrNotFound.Error())
}

func TestExecuteWritesNoBundleWithoutAVault(t *testing.T) {
	base := t.TempDir()
	writeLevelDB(t, extensionSettings(base, binance.ExtensionID), map[string]string{"unrelated": "{}"})
	output := filepath.Join(t.TempDir(), "case.hwd")
	options := Options{Browser: "chrome", ProfilePath: base, Wallets: wallet.All(), Output: output}

	summary, err := Execute(context.Background(), NewPlan(Discover(options), options), options, "test")

	require.EqualError(t, err, "no supported wallet vault was extracted")
	require.Len(t, summary.Results, 6)
	_, statErr := os.Stat(output)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestExecuteStopsWhenCanceled(t *testing.T) {
	base := newUserDataDir(t)
	options := Options{Browser: "chrome", ProfilePath: base, Wallets: wallet.All(), Output: filepath.Join(t.TempDir(), "case.hwd")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Execute(ctx, NewPlan(Discover(options), options), options, "test")

	require.ErrorIs(t, err, context.Canceled)
}

func TestExtractionResult(t *testing.T) {
	extraction := Extraction{UserDataDirID: "chrome", Profile: "Default", Wallet: "phantom"}
	noVault := fmt.Errorf("%w: no seed record", vault.ErrNotFound)
	skippedSeed := errors.New(`seed "x": unsupported`)
	for _, testCase := range []struct {
		name    string
		count   int
		skipped []error
		err     error
		want    Outcome
		wantErr string
	}{
		{"vault", 1, nil, nil, OutcomeOK, ""},
		{"vault beside a skipped record", 1, []error{skippedSeed}, nil, OutcomePartial, ""},
		{"skipped records alone", 0, []error{skippedSeed}, nil, OutcomeError, skippedSeed.Error()},
		{"no vault", 0, nil, noVault, OutcomeAbsent, noVault.Error()},
		{"no vault after skipped records", 0, []error{skippedSeed}, noVault, OutcomeError, noVault.Error()},
		{"unreadable storage", 0, nil, errors.New("open storage copy: corrupt"), OutcomeError, "open storage copy: corrupt"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got := extractionResult(extraction, testCase.count, testCase.skipped, testCase.err)
			assert.Equal(t, testCase.want, got.Outcome)
			assert.Equal(t, testCase.count, got.Count)
			assert.Equal(t, testCase.skipped, got.Skipped)
			if testCase.wantErr == "" {
				assert.NoError(t, got.Err)
			} else {
				assert.EqualError(t, got.Err, testCase.wantErr)
			}
		})
	}
}

// The bundle keeps an error's text, never a code for it; skipped records keep theirs beside the outcome.
func TestSummaryRows(t *testing.T) {
	summary := Summary{Results: []Result{
		dirFailure("chrome", errors.New("permission denied")),
		{
			UserDataDirID: "chrome", Profile: "Default", Wallet: "trust",
			Outcome: OutcomePartial, Count: 1, Skipped: []error{errors.New(`StoredKey "x" is not valid JSON`)},
		},
	}}

	assert.Equal(t, []bundle.Row{
		{Browser: "chrome", Outcome: "error", Detail: "permission denied"},
		{Browser: "chrome", Profile: "Default", Wallet: "trust", Outcome: "partial", Vaults: 1, Skipped: []string{`StoredKey "x" is not valid JSON`}},
	}, summary.rows())
}
