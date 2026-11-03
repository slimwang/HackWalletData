// Package chromium knows where Chromium-based browsers keep profiles and wallet extension storage.
package chromium

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

// Chrome's on-disk directory names. They are constants so a rename of a Go
// identifier can never rewrite the path a profile is actually read from.
const (
	localExtensionSettingsDir = "Local Extension Settings"
	indexedDBDir              = "IndexedDB"
)

// ExtensionLocation is where a wallet extension keeps its vault in a profile.
type ExtensionLocation struct {
	ID      string
	Storage vault.StorageKind
}

// Discover reads -p's user data dir when given, else the browser's default one, which is absent when not installed.
func Discover(chromiumBrowser browser.Browser, options browser.DiscoverOptions) ([]browser.UserDataDir, error) {
	dirPath := options.ProfilePath
	if dirPath == "" {
		defaultPath, err := chromiumBrowser.DefaultUserDataDir()
		if err != nil {
			return nil, err
		}
		dirPath = defaultPath
	}
	profiles, err := discoverProfiles(dirPath)
	if errors.Is(err, fs.ErrNotExist) && options.ProfilePath == "" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dirPath, err)
	}
	return []browser.UserDataDir{{
		ID: browser.UserDataDirID(chromiumBrowser.Name), Browser: chromiumBrowser, Path: dirPath, Profiles: profiles,
	}}, nil
}

func discoverProfiles(dirPath string) ([]browser.Profile, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() && isProfileName(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	profiles := make([]browser.Profile, len(names))
	for i, name := range names {
		profiles[i] = browser.Profile{Name: name, Dir: name}
	}
	return profiles, nil
}

func isProfileName(name string) bool {
	return name == "Default" || name == "Guest Profile" || name == "System Profile" || strings.HasPrefix(name, "Profile ")
}

// StoragePath is a wallet extension's LevelDB directory, slash-separated and relative to the user data dir.
func StoragePath(profile browser.Profile, location ExtensionLocation) (string, error) {
	if location.ID == "" {
		return "", errors.New("extension ID is empty")
	}
	switch location.Storage {
	case vault.LocalExtensionSettings:
		return path.Join(profile.Dir, localExtensionSettingsDir, location.ID), nil
	case vault.IndexedDB:
		return path.Join(profile.Dir, indexedDBDir, "chrome-extension_"+location.ID+"_0.indexeddb.leveldb"), nil
	default:
		return "", fmt.Errorf("unsupported extension storage kind %v", location.Storage)
	}
}
