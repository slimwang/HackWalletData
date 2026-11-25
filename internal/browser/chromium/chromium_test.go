package chromium

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/indexeddb"
)

func chrome(t *testing.T) browser.Browser {
	t.Helper()
	chromeBrowser, ok := browser.Lookup("chrome")
	require.True(t, ok)
	return chromeBrowser
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
}

func TestDiscoverReadsTheProfilesOfAUserDataDir(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"Profile 2", "Default", "Guest Profile", "System Profile", "Crashpad", "Snapshot"} {
		require.NoError(t, os.MkdirAll(filepath.Join(base, name), 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(base, "Profile 3"), nil, 0o600))

	dirs, err := Discover(chrome(t), base)
	require.NoError(t, err)

	assert.Equal(t, []browser.UserDataDir{{
		Browser: chrome(t), Path: base,
		Profiles: []browser.Profile{
			{Name: "Default", RelativePath: "Default"},
			{Name: "Guest Profile", RelativePath: "Guest Profile"},
			{Name: "Profile 2", RelativePath: "Profile 2"},
			{Name: "System Profile", RelativePath: "System Profile"},
		},
	}}, dirs)
}

// chrome://version shows a profile dir, so -p given one reads that profile alone from its user data dir.
func TestDiscoverTakesAProfileDirAsThatProfileOfItsParent(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, localStateFile))
	writeFile(t, filepath.Join(base, "Default", preferencesFile))
	writeFile(t, filepath.Join(base, "Profile 1", preferencesFile))

	dirs, err := Discover(chrome(t), filepath.Join(base, "Profile 1"))
	require.NoError(t, err)

	assert.Equal(t, []browser.UserDataDir{{
		Browser: chrome(t), Path: base, Profiles: []browser.Profile{{Name: "Profile 1", RelativePath: "Profile 1"}},
	}}, dirs)
}

// -p names a dir the operator chose, so a missing one is an error rather than an uninstalled browser.
func TestDiscoverRejectsAMissingUserDataDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	_, err := Discover(chrome(t), missing)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NotContains(t, err.Error(), missing, "the bundle keeps this text, and the path would name the user")
}

func TestStorageRelativePathUsesChromeOnDiskNames(t *testing.T) {
	const extensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	profile := browser.Profile{Name: "Default", RelativePath: "Default"}
	for _, testCase := range []struct {
		storage browser.StorageKind
		want    string
	}{
		{browser.LocalExtensionSettings, "Default/Local Extension Settings/" + extensionID},
		{browser.IndexedDB, "Default/IndexedDB/chrome-extension_" + extensionID + "_0.indexeddb.leveldb"},
	} {
		got, err := storageRelativePath(profile, extensionID, testCase.storage)
		require.NoErrorf(t, err, "%s", testCase.storage)
		assert.Equalf(t, testCase.want, got, "%s", testCase.storage)
	}
}

func TestStorageRelativePathRejectsIncompleteLocation(t *testing.T) {
	profile := browser.Profile{Name: "Default", RelativePath: "Default"}
	_, err := storageRelativePath(profile, "", browser.LocalExtensionSettings)
	require.Error(t, err)
	_, err = storageRelativePath(profile, "id", 0)
	require.Error(t, err)
}

func TestLocateStorage(t *testing.T) {
	base := t.TempDir()
	dir := browser.UserDataDir{Browser: chrome(t), Path: base}
	profile := browser.Profile{Name: "Default", RelativePath: "Default"}
	writeFile(t, filepath.Join(base, "Default", localExtensionSettingsDir, "present", "CURRENT"))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "Default", localExtensionSettingsDir, "empty"), 0o700))

	relativePath, present, err := LocateStorage(dir, profile, "present", browser.LocalExtensionSettings)
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, "Default/Local Extension Settings/present", relativePath)

	_, present, err = LocateStorage(dir, profile, "missing", browser.LocalExtensionSettings)
	require.NoError(t, err)
	assert.False(t, present, "an extension without storage is absent, not an error")

	_, _, err = LocateStorage(dir, profile, "empty", browser.LocalExtensionSettings)
	require.ErrorIs(t, err, errNotLevelDB)
}

// Chrome sorts IndexedDB keys with its own comparer, and LevelDB refuses to open a store under any other.
func TestOpenStorageUsesTheComparerItsKindNeeds(t *testing.T) {
	storage := t.TempDir()
	db, err := leveldb.OpenFile(storage, &opt.Options{Comparer: indexeddb.Comparer{}})
	require.NoError(t, err)
	require.NoError(t, db.Put([]byte("key"), []byte("value"), nil))
	require.NoError(t, db.Close())

	_, err = OpenStorage(storage, browser.LocalExtensionSettings)
	require.Error(t, err)

	opened, err := OpenStorage(storage, browser.IndexedDB)
	require.NoError(t, err)
	defer func() { assert.NoError(t, opened.Close()) }()
	value, err := opened.Get([]byte("key"), nil)
	require.NoError(t, err)
	assert.Equal(t, "value", string(value))
	require.Error(t, opened.Put([]byte("key"), []byte("changed"), nil), "a storage copy is opened read-only")
}
