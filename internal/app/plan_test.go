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

func chrome(t *testing.T) browser.Browser {
	t.Helper()
	b, ok := browser.Lookup("chrome")
	require.True(t, ok)
	return b
}

func chromeDir(t *testing.T, base string, profiles ...string) browser.UserDataDir {
	t.Helper()
	dir := browser.UserDataDir{Browser: chrome(t), Path: base}
	for _, name := range profiles {
		dir.Profiles = append(dir.Profiles, browser.Profile{Name: name, Dir: name})
	}
	return dir
}

// jobNames lists a dir plan's jobs as profile/wallet: storage, since a wallet carries functions DeepEqual cannot compare.
func jobNames(planned dirPlan) []string {
	names := make([]string, len(planned.jobs))
	for i, j := range planned.jobs {
		names[i] = j.profile.Name + "/" + j.wallet.Name + ": " + j.storage
	}
	return names
}

func TestNewPlan(t *testing.T) {
	base := newUserDataDir(t)
	dir := chromeDir(t, base, "Default")
	failed := Result{Browser: "edge", Outcome: OutcomeError, Err: errors.New("permission denied")}

	got := newPlan([]browser.UserDataDir{dir}, []Result{failed}, wallet.All())

	require.Len(t, got.dirs, 1)
	assert.Equal(t, dir, got.dirs[0].dir)
	assert.Equal(t, []string{
		"Default/binance: Default/Local Extension Settings/" + binance.ExtensionID,
		"Default/metamask: Default/Local Extension Settings/" + metamask.ExtensionID,
	}, jobNames(got.dirs[0]))
	require.Len(t, got.skipped, 5)
	require.ErrorIs(t, got.skipped[2].Err, errNotLevelDB)
	got.skipped[2].Err = nil
	skipped := func(walletName string, outcome Outcome) Result {
		return Result{Browser: "chrome", Profile: "Default", Wallet: walletName, Outcome: outcome}
	}
	// The browser failure comes first, then each profile's skipped wallets in registry order.
	assert.Equal(t, []Result{
		failed,
		skipped("coinbase", OutcomeAbsent),
		skipped("okx", OutcomeError),
		skipped("phantom", OutcomeAbsent),
		skipped("trust", OutcomeAbsent),
	}, got.skipped)
}

func TestNewPlanPlansOnlySelectedWallets(t *testing.T) {
	base := newUserDataDir(t)
	selected, ok := wallet.Lookup("metamask")
	require.True(t, ok)

	got := newPlan([]browser.UserDataDir{chromeDir(t, base, "Default")}, nil, []wallet.Wallet{selected})

	require.Len(t, got.dirs, 1)
	assert.Equal(t, []string{"Default/metamask: Default/Local Extension Settings/" + metamask.ExtensionID}, jobNames(got.dirs[0]))
	assert.Empty(t, got.skipped)
}

func TestNewPlanLeavesOutADirWithNothingToExtract(t *testing.T) {
	base := newUserDataDir(t)
	selected, ok := wallet.Lookup("phantom")
	require.True(t, ok)

	got := newPlan([]browser.UserDataDir{chromeDir(t, base, "Default")}, nil, []wallet.Wallet{selected})

	assert.Empty(t, got.dirs)
	assert.Equal(t, []Result{{Browser: "chrome", Profile: "Default", Wallet: "phantom", Outcome: OutcomeAbsent}}, got.skipped)
}

func TestDiscoverDropsProfilesWithoutWalletStorage(t *testing.T) {
	base := newUserDataDir(t)

	dirs, failed := discover(ArchiveOptions{Browsers: []browser.Browser{chrome(t)}, UserDataDir: base})

	assert.Empty(t, failed)
	assert.Equal(t, []browser.UserDataDir{chromeDir(t, base, "Default")}, dirs)
}

func TestDiscoverReportsAnUnreadableUserDataDir(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	dirs, failed := discover(ArchiveOptions{Browsers: []browser.Browser{chrome(t)}, UserDataDir: notADir})

	assert.Empty(t, dirs)
	require.Len(t, failed, 1)
	assert.Equal(t, "chrome", failed[0].Browser)
	assert.Empty(t, failed[0].Profile)
	assert.Equal(t, OutcomeError, failed[0].Outcome)
	require.Error(t, failed[0].Err)
}

func TestEngineOfRejectsABrowserWithoutABasePackage(t *testing.T) {
	_, err := engineOf(browser.Browser{Name: "netscape"})

	require.ErrorContains(t, err, "netscape: no base package")
}
