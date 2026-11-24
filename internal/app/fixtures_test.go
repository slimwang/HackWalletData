package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/okx"
)

// syntheticMetaMaskVault parses but decrypts under no password: zero-value test data.
const syntheticMetaMaskVault = `{"vault":"{\"data\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"iv\":\"AAAA\",\"salt\":\"AAAA\"}"}`

func extensionSettings(userDataDir, extensionID string) string {
	return filepath.Join(userDataDir, "Default", "Local Extension Settings", extensionID)
}

func writeLevelDB(t *testing.T, storage string, entries map[string]string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(storage, 0o700))
	db, err := leveldb.OpenFile(storage, nil)
	require.NoError(t, err)
	for key, value := range entries {
		require.NoError(t, db.Put([]byte(key), []byte(value), nil))
	}
	require.NoError(t, db.Close())
}

// newUserDataDir holds MetaMask with a vault, Binance storage without one, and OKX storage that is not LevelDB.
func newUserDataDir(t *testing.T) string {
	t.Helper()
	userDataDir := t.TempDir()
	writeLevelDB(t, extensionSettings(userDataDir, metamask.ExtensionID), map[string]string{"KeyringController": syntheticMetaMaskVault})
	writeLevelDB(t, extensionSettings(userDataDir, binance.ExtensionID), map[string]string{"unrelated": "{}"})
	require.NoError(t, os.MkdirAll(extensionSettings(userDataDir, okx.ExtensionID), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(userDataDir, "Profile 1"), 0o700))
	return userDataDir
}

func chrome(t *testing.T) browser.Browser {
	t.Helper()
	chromeBrowser, ok := browser.Lookup("chrome")
	require.True(t, ok)
	return chromeBrowser
}

func chromeDir(t *testing.T, userDataDir string, profiles ...string) browser.UserDataDir {
	t.Helper()
	dir := browser.UserDataDir{Browser: chrome(t), Path: userDataDir}
	for _, name := range profiles {
		dir.Profiles = append(dir.Profiles, browser.Profile{Name: name, RelativePath: name})
	}
	return dir
}
