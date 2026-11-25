// Package chromium is the Chromium base: where its browsers keep profiles and extension storage, and how that storage
// is opened.
package chromium

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/indexeddb"
)

// Chrome's on-disk names are constants, so renaming a Go identifier can never move the path a profile is read from.
const (
	localExtensionSettingsDir = "Local Extension Settings"
	indexedDBDir              = "IndexedDB"
	localStateFile            = "Local State"
	preferencesFile           = "Preferences"
)

// Discover reads the user data dir at profilePath, or the one profile there when profilePath is a profile dir, as
// chrome://version shows it. Without profilePath it reads the browser's default user data dir, which is absent when
// the browser is not installed; a path the operator named must exist.
func Discover(chromiumBrowser browser.Browser, profilePath string) ([]browser.UserDataDir, error) {
	if profilePath != "" {
		if dir, ok := dirFromProfilePath(chromiumBrowser, profilePath); ok {
			return []browser.UserDataDir{dir}, nil
		}
		dir, err := readUserDataDir(chromiumBrowser, profilePath)
		if err != nil {
			return nil, err
		}
		return []browser.UserDataDir{dir}, nil
	}
	defaultPath, err := chromiumBrowser.DefaultUserDataDirPath()
	if err != nil {
		return nil, err
	}
	dir, err := readUserDataDir(chromiumBrowser, defaultPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []browser.UserDataDir{dir}, nil
}

// dirFromProfilePath takes a profile dir, which keeps Preferences but no Local State, as that one profile of its parent.
func dirFromProfilePath(chromiumBrowser browser.Browser, profilePath string) (browser.UserDataDir, bool) {
	if !isRegularFile(filepath.Join(profilePath, preferencesFile)) || isRegularFile(filepath.Join(profilePath, localStateFile)) {
		return browser.UserDataDir{}, false
	}
	clean := filepath.Clean(profilePath)
	name := filepath.Base(clean)
	return browser.UserDataDir{
		Browser:  chromiumBrowser,
		Path:     filepath.Dir(clean),
		Profiles: []browser.Profile{{Name: name, RelativePath: name}},
	}, true
}

func isRegularFile(filePath string) bool {
	info, err := os.Stat(filePath)
	return err == nil && info.Mode().IsRegular()
}

func readUserDataDir(chromiumBrowser browser.Browser, userDataDirPath string) (browser.UserDataDir, error) {
	entries, err := os.ReadDir(userDataDirPath)
	if err != nil {
		// The operator named this dir, or it is the browser's default; its path would only add the user name.
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		return browser.UserDataDir{}, fmt.Errorf("read user data dir: %w", err)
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
		profiles[i] = browser.Profile{Name: name, RelativePath: name}
	}
	return browser.UserDataDir{Browser: chromiumBrowser, Path: userDataDirPath, Profiles: profiles}, nil
}

func isProfileName(name string) bool {
	return name == "Default" || name == "Guest Profile" || name == "System Profile" || strings.HasPrefix(name, "Profile ")
}

// errNotLevelDB marks storage that exists but holds nothing a wallet could open.
var errNotLevelDB = errors.New("storage holds no LevelDB files")

// LocateStorage finds the LevelDB directory an extension keeps storage of kind in, relative to dir. It is absent when
// the extension keeps none in profile; storage that cannot be checked, or holds no LevelDB files, is an error.
func LocateStorage(
	dir browser.UserDataDir, profile browser.Profile, extensionID string, kind browser.StorageKind,
) (relativePath string, present bool, err error) {
	relativePath, err = storageRelativePath(profile, extensionID, kind)
	if err != nil {
		return "", false, err
	}
	storagePath := filepath.Join(dir.Path, filepath.FromSlash(relativePath))
	entries, err := os.ReadDir(storagePath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", false, err
	case !hasLevelDBFile(entries):
		return "", false, fmt.Errorf("%s: %w", storagePath, errNotLevelDB)
	}
	return relativePath, true, nil
}

func storageRelativePath(profile browser.Profile, extensionID string, kind browser.StorageKind) (string, error) {
	if extensionID == "" {
		return "", errors.New("extension ID is empty")
	}
	switch kind {
	case browser.LocalExtensionSettings:
		return path.Join(profile.RelativePath, localExtensionSettingsDir, extensionID), nil
	case browser.IndexedDB:
		return path.Join(profile.RelativePath, indexedDBDir, "chrome-extension_"+extensionID+"_0.indexeddb.leveldb"), nil
	default:
		return "", fmt.Errorf("unsupported extension storage kind %v", kind)
	}
}

func hasLevelDBFile(entries []fs.DirEntry) bool {
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && (name == "CURRENT" || strings.HasPrefix(name, "MANIFEST-") || strings.HasSuffix(name, ".ldb")) {
			return true
		}
	}
	return false
}

// OpenStorage opens a copy of extension storage read-only, ordered as its kind requires: Chrome sorts IndexedDB keys
// with its own comparer.
func OpenStorage(storageCopyPath string, kind browser.StorageKind) (*leveldb.DB, error) {
	options := &opt.Options{ReadOnly: true, ErrorIfMissing: true}
	if kind == browser.IndexedDB {
		options.Comparer = indexeddb.Comparer{}
	}
	return leveldb.OpenFile(storageCopyPath, options)
}
