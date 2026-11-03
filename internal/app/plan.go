package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/browser/chromium"
	"github.com/slimwang/hackwalletdata/internal/snapshot"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// Extraction is plain data, looked up again when it runs, so a Plan prints as it is and compares with DeepEqual.
type Extraction struct {
	UserDataDirID browser.UserDataDirID
	Profile       string // Profile.Name; "" in a result about a whole user data dir
	Wallet        string // Wallet.Name(); "" in a result about a whole user data dir
}

// Plan lists extractions in output order, the storage each one captures, and the selected wallets that cannot run.
type Plan struct {
	Dirs        []browser.UserDataDir
	Files       []snapshot.File
	Extractions []Extraction
	Skipped     []Result
}

// NewPlan only stats each selected wallet's storage, so it opens nothing.
func NewPlan(discovery Discovery, options Options) Plan {
	plan := Plan{Dirs: discovery.Dirs, Skipped: append([]Result(nil), discovery.Failed...)}
	for _, dir := range discovery.Dirs {
		for _, profile := range dir.Profiles {
			for _, selected := range options.Wallets {
				extraction := Extraction{UserDataDirID: dir.ID, Profile: profile.Name, Wallet: selected.Name()}
				file, ok, err := locate(dir, profile, selected)
				switch {
				case err != nil:
					plan.Skipped = append(plan.Skipped, Result{Extraction: extraction, Outcome: OutcomeError, Err: err})
				case !ok:
					plan.Skipped = append(plan.Skipped, Result{Extraction: extraction, Outcome: OutcomeAbsent})
				default:
					plan.Extractions = append(plan.Extractions, extraction)
					plan.Files = append(plan.Files, file)
				}
			}
		}
	}
	return plan
}

// errNotLevelDB marks storage that exists but that no wallet extractor could open.
var errNotLevelDB = errors.New("storage holds no LevelDB files")

// locate is absent when the extension keeps no storage in the profile; storage that cannot be checked is an error.
func locate(dir browser.UserDataDir, profile browser.Profile, supported wallet.Wallet) (snapshot.File, bool, error) {
	relativePath, err := storagePath(dir, profile, supported)
	if err != nil {
		return snapshot.File{}, false, err
	}
	fullPath := filepath.Join(dir.Path, filepath.FromSlash(relativePath))
	entries, err := os.ReadDir(fullPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return snapshot.File{}, false, nil
	case err != nil:
		return snapshot.File{}, false, err
	case !hasLevelDBFile(entries):
		return snapshot.File{}, false, fmt.Errorf("%s: %w", fullPath, errNotLevelDB)
	}
	return snapshot.File{UserDataDirID: string(dir.ID), UserDataDirPath: dir.Path, RelativePath: relativePath}, true, nil
}

// storagePath dispatches on Base, as discover does.
func storagePath(dir browser.UserDataDir, profile browser.Profile, supported wallet.Wallet) (string, error) {
	switch dir.Browser.Base {
	case browser.Chromium:
		return chromium.StoragePath(profile, chromium.ExtensionLocation{ID: supported.ExtensionID(), Storage: supported.Storage()})
	default:
		return "", fmt.Errorf("%s: no base package", dir.Browser.Name)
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
