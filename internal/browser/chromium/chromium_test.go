package chromium

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

func chrome(t *testing.T) browser.Browser {
	t.Helper()
	chromeBrowser, ok := browser.Lookup("chrome")
	require.True(t, ok)
	return chromeBrowser
}

func TestDiscoverReadsProfilesOfProfilePath(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"Profile 2", "Default", "Guest Profile", "System Profile", "Crashpad", "Snapshot"} {
		require.NoError(t, os.MkdirAll(filepath.Join(base, name), 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(base, "Profile 3"), nil, 0o600))

	dirs, err := Discover(chrome(t), browser.DiscoverOptions{ProfilePath: base})
	require.NoError(t, err)

	assert.Equal(t, []browser.UserDataDir{{
		ID: "chrome", Browser: chrome(t), Path: base,
		Profiles: []browser.Profile{
			{Name: "Default", Dir: "Default"},
			{Name: "Guest Profile", Dir: "Guest Profile"},
			{Name: "Profile 2", Dir: "Profile 2"},
			{Name: "System Profile", Dir: "System Profile"},
		},
	}}, dirs)
}

// -p names a dir the operator chose, so a missing one is an error rather than an uninstalled browser.
func TestDiscoverRejectsMissingProfilePath(t *testing.T) {
	_, err := Discover(chrome(t), browser.DiscoverOptions{ProfilePath: filepath.Join(t.TempDir(), "missing")})
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestStoragePathUsesChromeOnDiskNames(t *testing.T) {
	const extensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	profile := browser.Profile{Name: "Default", Dir: "Default"}
	for _, testCase := range []struct {
		storage vault.StorageKind
		want    string
	}{
		{vault.LocalExtensionSettings, "Default/Local Extension Settings/" + extensionID},
		{vault.IndexedDB, "Default/IndexedDB/chrome-extension_" + extensionID + "_0.indexeddb.leveldb"},
	} {
		got, err := StoragePath(profile, ExtensionLocation{ID: extensionID, Storage: testCase.storage})
		require.NoErrorf(t, err, "%s", testCase.storage)
		assert.Equalf(t, testCase.want, got, "%s", testCase.storage)
	}
}

func TestStoragePathRejectsIncompleteLocation(t *testing.T) {
	profile := browser.Profile{Name: "Default", Dir: "Default"}
	_, err := StoragePath(profile, ExtensionLocation{Storage: vault.LocalExtensionSettings})
	require.Error(t, err)
	_, err = StoragePath(profile, ExtensionLocation{ID: "id"})
	require.Error(t, err)
}
