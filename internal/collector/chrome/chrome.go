package chrome

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/slimwang/HackWalletData/internal/types"
)

const BrowserName = "chrome"

// Chrome's on-disk directory names. They are constants so a rename of a Go
// identifier can never rewrite the path a profile is actually read from.
const (
	localExtensionSettingsDir = "Local Extension Settings"
	indexedDBDir              = "IndexedDB"
)

type CollectedTarget struct {
	Wallet  string
	Browser string
	Profile string
	TempDir string
}

type ExtensionLocation struct {
	ID      string
	Storage types.StorageKind
}

type fileState struct {
	Size    int64
	ModTime time.Time
}

func Collect(ctx context.Context, extensions map[string]ExtensionLocation) ([]CollectedTarget, []types.Warning, func() error, error) {
	baseDir, err := userDataDir()
	if err != nil {
		return nil, nil, nil, err
	}
	return CollectFromBase(ctx, baseDir, extensions)
}

func CollectFromBase(ctx context.Context, baseDir string, extensions map[string]ExtensionLocation) ([]CollectedTarget, []types.Warning, func() error, error) {
	info, err := os.Stat(baseDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("Chrome user data directory is unavailable: %w", err)
	}
	if !info.IsDir() {
		return nil, nil, nil, fmt.Errorf("Chrome user data path is not a directory: %s", baseDir)
	}

	tempRoot, err := os.MkdirTemp("", "hackwalletdata-*")
	if err != nil {
		return nil, nil, nil, err
	}
	cleanup := func() error { return os.RemoveAll(tempRoot) }

	profiles, err := findProfiles(baseDir)
	if err != nil {
		_ = cleanup()
		return nil, nil, nil, err
	}
	walletNames := make([]string, 0, len(extensions))
	for name := range extensions {
		walletNames = append(walletNames, name)
	}
	sort.Strings(walletNames)

	var targets []CollectedTarget
	var warnings []types.Warning
	for _, profile := range profiles {
		for _, walletName := range walletNames {
			if err := ctx.Err(); err != nil {
				_ = cleanup()
				return nil, nil, nil, err
			}
			extensionDir, err := extensionStorageDir(baseDir, profile, extensions[walletName])
			if err != nil {
				_ = cleanup()
				return nil, nil, nil, err
			}
			if !isLevelDBDir(extensionDir) {
				if _, statErr := os.Stat(extensionDir); statErr == nil {
					warnings = append(warnings, types.Warning{
						Code:    "storage_not_leveldb",
						Message: fmt.Sprintf("%s/%s/%s storage exists at %s but holds no LevelDB files", BrowserName, profile, walletName, extensionDir),
					})
				}
				continue
			}
			destination := filepath.Join(tempRoot, sanitize(walletName), sanitize(profile))
			if err := copyConsistentDirectory(extensionDir, destination); err != nil {
				warnings = append(warnings, types.Warning{
					Code:    "collection_failed",
					Message: fmt.Sprintf("%s/%s/%s could not be copied consistently: %v", BrowserName, profile, walletName, err),
				})
				_ = os.RemoveAll(destination)
				continue
			}
			targets = append(targets, CollectedTarget{
				Wallet:  walletName,
				Browser: BrowserName,
				Profile: profile,
				TempDir: destination,
			})
		}
	}
	return targets, warnings, cleanup, nil
}

func extensionStorageDir(baseDir, profile string, location ExtensionLocation) (string, error) {
	if location.ID == "" {
		return "", errors.New("Chrome extension ID is empty")
	}
	switch location.Storage {
	case types.LocalExtensionSettings:
		return filepath.Join(baseDir, profile, localExtensionSettingsDir, location.ID), nil
	case types.IndexedDB:
		return filepath.Join(baseDir, profile, indexedDBDir, "chrome-extension_"+location.ID+"_0.indexeddb.leveldb"), nil
	default:
		return "", fmt.Errorf("unsupported Chrome extension storage kind %q", location.Storage)
	}
}

func userDataDir() (string, error) {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(base, "Google", "Chrome", "User Data"), nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", "Google", "Chrome"), nil
	case "linux":
		configDir := os.Getenv("XDG_CONFIG_HOME")
		if configDir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			configDir = filepath.Join(home, ".config")
		}
		return filepath.Join(configDir, "google-chrome"), nil
	default:
		return "", fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}
}

func findProfiles(baseDir string) ([]string, error) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, err
	}
	var profiles []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "Default" || name == "Guest Profile" || name == "System Profile" || strings.HasPrefix(name, "Profile ") {
			profiles = append(profiles, name)
		}
	}
	sort.Strings(profiles)
	return profiles, nil
}

func isLevelDBDir(path string) bool {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "CURRENT" || strings.HasPrefix(name, "MANIFEST-") || strings.HasSuffix(name, ".ldb") {
			return true
		}
	}
	return false
}

// errSourceChanged reports that the browser wrote to the LevelDB directory while
// it was being copied. It is transient by nature, so the copy is retried.
var errSourceChanged = errors.New("source changed during copy")

const (
	copyAttempts   = 4
	copyRetryDelay = 100 * time.Millisecond
)

// copyConsistentDirectory copies a LevelDB directory that the browser may be
// writing to, retrying while the source keeps changing underneath it.
func copyConsistentDirectory(source, destination string) error {
	return retryWhileSourceChanges(func(attempt int) error {
		if attempt > 0 {
			if err := os.RemoveAll(destination); err != nil {
				return err
			}
		}
		return copyDirectoryOnce(source, destination)
	})
}

// retryWhileSourceChanges reruns attempt while it reports errSourceChanged.
// Any other error is final, and so is the last attempt.
func retryWhileSourceChanges(attempt func(int) error) error {
	var err error
	for i := range copyAttempts {
		if i > 0 {
			time.Sleep(copyRetryDelay)
		}
		if err = attempt(i); err == nil || !errors.Is(err, errSourceChanged) {
			return err
		}
	}
	return err
}

func copyDirectoryOnce(source, destination string) error {
	before, err := readFileStates(source)
	if err != nil {
		return err
	}
	if len(before) == 0 {
		return errors.New("no LevelDB files found")
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return err
	}
	for name := range before {
		if err := copyFile(filepath.Join(source, name), filepath.Join(destination, name)); err != nil {
			return err
		}
	}
	after, err := readFileStates(source)
	if err != nil {
		return err
	}
	if len(before) != len(after) {
		return fmt.Errorf("%w: file set", errSourceChanged)
	}
	for name, first := range before {
		second, ok := after[name]
		if !ok || first.Size != second.Size || !first.ModTime.Equal(second.ModTime) {
			return fmt.Errorf("%w: %s", errSourceChanged, name)
		}
	}
	return nil
}

func readFileStates(dir string) (map[string]fileState, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	result := make(map[string]fileState)
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "LOCK" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		result[entry.Name()] = fileState{Size: info.Size(), ModTime: info.ModTime()}
	}
	return result, nil
}

func copyFile(source, destination string) (err error) {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
	}()
	if _, err = io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func sanitize(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, value)
}
