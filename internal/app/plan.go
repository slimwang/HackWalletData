package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// plan is what archive extracts, one user data dir at a time and in output order, and the results of everything
// that will not be extracted.
type plan struct {
	dirs    []dirPlan
	skipped []Result
}

// dirPlan is one user data dir's jobs, which are captured together.
type dirPlan struct {
	dir  browser.UserDataDir
	jobs []job
}

// job is one wallet in one profile, and the storage it reads: slash-separated, relative to the user data dir.
type job struct {
	profile browser.Profile
	wallet  wallet.Wallet
	storage string
}

// newPlan only stats each selected wallet's storage, so it opens nothing.
func newPlan(dirs []browser.UserDataDir, failed []Result, wallets []wallet.Wallet) plan {
	p := plan{skipped: slices.Clone(failed)}
	for _, dir := range dirs {
		planned := dirPlan{dir: dir}
		for _, profile := range dir.Profiles {
			for _, w := range wallets {
				storage, ok, err := locate(dir, profile, w)
				switch {
				case err != nil:
					p.skipped = append(p.skipped, newResult(dir, profile, w, OutcomeError, err))
				case !ok:
					p.skipped = append(p.skipped, newResult(dir, profile, w, OutcomeAbsent, nil))
				default:
					planned.jobs = append(planned.jobs, job{profile: profile, wallet: w, storage: storage})
				}
			}
		}
		if len(planned.jobs) > 0 {
			p.dirs = append(p.dirs, planned)
		}
	}
	return p
}

// errNotLevelDB marks storage that exists but that no wallet extractor could open.
var errNotLevelDB = errors.New("storage holds no LevelDB files")

// locate is absent when the extension keeps no storage in the profile; storage that cannot be checked is an error.
func locate(dir browser.UserDataDir, profile browser.Profile, w wallet.Wallet) (string, bool, error) {
	relativePath, err := storagePath(dir, profile, w)
	if err != nil {
		return "", false, err
	}
	fullPath := filepath.Join(dir.Path, filepath.FromSlash(relativePath))
	entries, err := os.ReadDir(fullPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", false, err
	case !hasLevelDBFile(entries):
		return "", false, fmt.Errorf("%s: %w", fullPath, errNotLevelDB)
	}
	return relativePath, true, nil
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
