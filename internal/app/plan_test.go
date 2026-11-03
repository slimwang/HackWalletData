package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/snapshot"
	"github.com/slimwang/hackwalletdata/internal/wallet"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/okx"
)

// syntheticMetaMaskVault parses but decrypts under no password: zero-value test data.
const syntheticMetaMaskVault = `{"vault":"{\"data\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"iv\":\"AAAA\",\"salt\":\"AAAA\"}"}`

func extensionSettings(base, extensionID string) string {
	return filepath.Join(base, "Default", "Local Extension Settings", extensionID)
}

func writeLevelDB(t *testing.T, dir string, records map[string]string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	db, err := leveldb.OpenFile(dir, nil)
	require.NoError(t, err)
	for key, value := range records {
		require.NoError(t, db.Put([]byte(key), []byte(value), nil))
	}
	require.NoError(t, db.Close())
}

// newUserDataDir holds MetaMask with a vault, Binance storage without one, and OKX storage that is not LevelDB.
func newUserDataDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	writeLevelDB(t, extensionSettings(base, metamask.ExtensionID), map[string]string{"KeyringController": syntheticMetaMaskVault})
	writeLevelDB(t, extensionSettings(base, binance.ExtensionID), map[string]string{"unrelated": "{}"})
	require.NoError(t, os.MkdirAll(extensionSettings(base, okx.ExtensionID), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "Profile 1"), 0o700))
	return base
}

func chromeDir(t *testing.T, base string, profiles ...string) browser.UserDataDir {
	t.Helper()
	chrome, ok := browser.Lookup("chrome")
	require.True(t, ok)
	dir := browser.UserDataDir{ID: "chrome", Browser: chrome, Path: base}
	for _, name := range profiles {
		dir.Profiles = append(dir.Profiles, browser.Profile{Name: name, Dir: name})
	}
	return dir
}

func TestNewPlan(t *testing.T) {
	base := newUserDataDir(t)
	dir := chromeDir(t, base, "Default")
	failed := dirFailure("edge", errors.New("permission denied"))

	got := NewPlan(Discovery{Dirs: []browser.UserDataDir{dir}, Failed: []Result{failed}}, Options{Wallets: wallet.All()})

	extraction := func(walletName string) Extraction {
		return Extraction{UserDataDirID: "chrome", Profile: "Default", Wallet: walletName}
	}
	file := func(extensionID string) snapshot.File {
		return snapshot.File{UserDataDirID: "chrome", UserDataDirPath: base, RelativePath: "Default/Local Extension Settings/" + extensionID}
	}
	require.Len(t, got.Skipped, 5)
	require.ErrorIs(t, got.Skipped[2].Err, errNotLevelDB)
	got.Skipped[2].Err = nil
	assert.Equal(t, Plan{
		Dirs:        []browser.UserDataDir{dir},
		Files:       []snapshot.File{file(binance.ExtensionID), file(metamask.ExtensionID)},
		Extractions: []Extraction{extraction("binance"), extraction("metamask")},
		// The dir failure comes first, then each profile's skipped wallets in registry order.
		Skipped: []Result{
			failed,
			{Extraction: extraction("coinbase"), Outcome: OutcomeAbsent},
			{Extraction: extraction("okx"), Outcome: OutcomeError},
			{Extraction: extraction("phantom"), Outcome: OutcomeAbsent},
			{Extraction: extraction("trust"), Outcome: OutcomeAbsent},
		},
	}, got)
}

func TestNewPlanPlansOnlySelectedWallets(t *testing.T) {
	base := newUserDataDir(t)
	dir := chromeDir(t, base, "Default")
	selected, ok := wallet.Lookup("metamask")
	require.True(t, ok)

	got := NewPlan(Discovery{Dirs: []browser.UserDataDir{dir}}, Options{Wallets: []wallet.Wallet{selected}})

	assert.Equal(t, []Extraction{{UserDataDirID: "chrome", Profile: "Default", Wallet: "metamask"}}, got.Extractions)
	assert.Empty(t, got.Skipped)
}

func TestDiscoverDropsProfilesWithoutWalletStorage(t *testing.T) {
	base := newUserDataDir(t)

	got := Discover(Options{Browser: "chrome", ProfilePath: base})

	assert.Empty(t, got.Failed)
	assert.Equal(t, []browser.UserDataDir{chromeDir(t, base, "Default")}, got.Dirs)
}

func TestDiscoverReportsAnUnreadableUserDataDir(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	got := Discover(Options{Browser: "chrome", ProfilePath: notADir})

	assert.Empty(t, got.Dirs)
	require.Len(t, got.Failed, 1)
	assert.Equal(t, Extraction{UserDataDirID: "chrome"}, got.Failed[0].Extraction)
	assert.Equal(t, OutcomeError, got.Failed[0].Outcome)
	require.Error(t, got.Failed[0].Err)
}
