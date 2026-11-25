package app

import (
	"context"
	"errors"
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
	"github.com/slimwang/hackwalletdata/internal/wallet/okx"
)

func TestValidateArchive(t *testing.T) {
	userDataDir := t.TempDir()
	bundlePath := filepath.Join(t.TempDir(), "case.hwd")

	options, err := ValidateArchive(ArchiveFlags{
		Browser: " Chrome ", ProfilePath: userDataDir, Wallet: "trust, metamask,trust", OutputPath: bundlePath,
	})

	require.NoError(t, err)
	require.Len(t, options.Browsers, 1)
	assert.Equal(t, "chrome", options.Browsers[0].Name)
	assert.Equal(t, userDataDir, options.ProfilePath)
	assert.Equal(t, bundlePath, options.BundlePath)
	require.Len(t, options.Wallets, 2)
	assert.Equal(t, "metamask", options.Wallets[0].Name, "wallets keep registry order")
	assert.Equal(t, "trust", options.Wallets[1].Name)
}

func TestValidateArchiveSelectsEveryBrowserByDefault(t *testing.T) {
	options, err := ValidateArchive(ArchiveFlags{Browser: "ALL", OutputPath: filepath.Join(t.TempDir(), "case.hwd")})

	require.NoError(t, err)
	assert.NotEmpty(t, options.Browsers)
	assert.Empty(t, options.ProfilePath)
}

func TestValidateArchiveRejectsBadFlagsBeforeReadingAnyProfile(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.hwd")
	require.NoError(t, os.WriteFile(existing, nil, 0o600))
	bundlePath := filepath.Join(dir, "case.hwd")
	for _, testCase := range []struct {
		name  string
		flags ArchiveFlags
		usage bool
		want  string
	}{
		{"unknown browser", ArchiveFlags{Browser: "netscape", OutputPath: bundlePath}, true, "unknown browser"},
		{"unknown wallet", ArchiveFlags{Wallet: "metamask,mystery", OutputPath: bundlePath}, true, `unknown wallet "mystery"`},
		{"empty wallet list", ArchiveFlags{Wallet: " , ", OutputPath: bundlePath}, true, "no wallets selected"},
		{"profile path with all", ArchiveFlags{ProfilePath: dir, OutputPath: bundlePath}, true, "single -b"},
		{"missing profile path", ArchiveFlags{Browser: "chrome", ProfilePath: filepath.Join(dir, "missing"), OutputPath: bundlePath}, false, "profile path"},
		{"profile path is a file", ArchiveFlags{Browser: "chrome", ProfilePath: existing, OutputPath: bundlePath}, false, "not a directory"},
		{"no output", ArchiveFlags{}, true, "-o needs a bundle path"},
		{"existing output", ArchiveFlags{OutputPath: existing}, false, "output file already exists"},
		{"missing output dir", ArchiveFlags{OutputPath: filepath.Join(dir, "missing", "case.hwd")}, false, "output dir"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := ValidateArchive(testCase.flags)
			require.ErrorContains(t, err, testCase.want)
			_, isUsage := errors.AsType[*UsageError](err)
			assert.Equal(t, testCase.usage, isUsage)
		})
	}
}

func outcomes(summary ArchiveSummary) map[string]Outcome {
	byWallet := make(map[string]Outcome, len(summary.Results))
	for _, result := range summary.Results {
		byWallet[result.Wallet] = result.Outcome
	}
	return byWallet
}

func archiveOptions(t *testing.T, profilePath string) ArchiveOptions {
	t.Helper()
	return ArchiveOptions{
		Browsers:    []browser.Browser{chrome(t)},
		Wallets:     wallet.All(),
		ProfilePath: profilePath,
		BundlePath:  filepath.Join(t.TempDir(), "case.hwd"),
		ToolVersion: "test",
	}
}

func TestArchiveWritesTheBundleAndReportsEveryWallet(t *testing.T) {
	options := archiveOptions(t, newUserDataDir(t))

	summary, err := Archive(context.Background(), options)

	require.NoError(t, err)
	assert.Equal(t, 1, summary.Failures(), "OKX storage that is not LevelDB makes the bundle partial")
	assert.Equal(t, 1, summary.Vaults())
	assert.Equal(t, map[string]Outcome{
		"binance": OutcomeAbsent, "coinbase": OutcomeAbsent, "metamask": OutcomeOK,
		"okx": OutcomeError, "phantom": OutcomeAbsent, "trust": OutcomeAbsent,
	}, outcomes(summary))

	written, err := bundle.Read(options.BundlePath)
	require.NoError(t, err)
	require.Len(t, written.Vaults, 1)
	assert.Equal(t, "metamask", written.Vaults[0].Wallet)
	assert.Equal(t, "chrome", written.Vaults[0].Browser)
	assert.Equal(t, "Default", written.Vaults[0].Profile)
	assert.Equal(t, summary.Rows(), written.Summary, "the bundle keeps the summary archive printed")
	rows := make(map[string]bundle.SummaryRow, len(written.Summary))
	for _, row := range written.Summary {
		rows[row.Wallet] = row
		assert.NotContains(t, row.Detail, options.ProfilePath, "a bundle never names the collecting machine's paths")
		assert.NotContains(t, row.Detail, filepath.Clean(os.TempDir()))
	}
	assert.Equal(t, bundle.SummaryRow{Browser: "chrome", Profile: "Default", Wallet: "metamask", Outcome: "ok", Vaults: 1}, rows["metamask"])
	assert.Equal(t, "error", rows["okx"].Outcome)
	okxStorage := filepath.Join("Default", "Local Extension Settings", okx.ExtensionID)
	assert.Equal(t, okxStorage+": storage holds no LevelDB files", rows["okx"].Detail, "paths are relative to the user data dir")
	assert.Equal(t, "absent", rows["binance"].Outcome)
	assert.Contains(t, rows["binance"].Detail, vault.ErrNotFound.Error())
}

func TestArchiveWritesNoBundleWithoutAVault(t *testing.T) {
	userDataDir := t.TempDir()
	writeLevelDB(t, extensionSettings(userDataDir, binance.ExtensionID), map[string]string{"unrelated": "{}"})
	options := archiveOptions(t, userDataDir)

	summary, err := Archive(context.Background(), options)

	require.EqualError(t, err, "no supported wallet vault was extracted")
	require.Len(t, summary.Results, 6)
	_, statErr := os.Stat(options.BundlePath)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestArchiveReportsAUserDataDirWithoutWalletStorage(t *testing.T) {
	options := archiveOptions(t, t.TempDir())

	summary, err := Archive(context.Background(), options)

	require.EqualError(t, err, "no wallet extension storage found")
	assert.Empty(t, summary.Rows())
}

func TestArchiveStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Archive(ctx, archiveOptions(t, newUserDataDir(t)))

	require.ErrorIs(t, err, context.Canceled)
}
