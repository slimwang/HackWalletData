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
)

// Chrome's on-disk directory names. They are constants so a rename of a Go
// identifier can never rewrite the path a profile is actually read from.
const (
	localExtensionSettingsDir = "Local Extension Settings"
	indexedDBDir              = "IndexedDB"
)

// Discover reads the user data dir at userDataDir when given, else b's default one, which is absent when b is not
// installed. A dir the operator named must exist.
func Discover(b browser.Browser, userDataDir string) ([]browser.UserDataDir, error) {
	dirPath := userDataDir
	if dirPath == "" {
		defaultPath, err := b.DefaultUserDataDir()
		if err != nil {
			return nil, err
		}
		dirPath = defaultPath
	}
	profiles, err := discoverProfiles(dirPath)
	if errors.Is(err, fs.ErrNotExist) && userDataDir == "" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dirPath, err)
	}
	return []browser.UserDataDir{{Browser: b, Path: dirPath, Profiles: profiles}}, nil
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

// StoragePath is the LevelDB directory an extension keeps storage of kind in, slash-separated and relative to the
// user data dir.
func StoragePath(profile browser.Profile, extensionID string, kind browser.StorageKind) (string, error) {
	if extensionID == "" {
		return "", errors.New("extension ID is empty")
	}
	switch kind {
	case browser.LocalExtensionSettings:
		return path.Join(profile.Dir, localExtensionSettingsDir, extensionID), nil
	case browser.IndexedDB:
		return path.Join(profile.Dir, indexedDBDir, "chrome-extension_"+extensionID+"_0.indexeddb.leveldb"), nil
	default:
		return "", fmt.Errorf("unsupported extension storage kind %v", kind)
	}
}
