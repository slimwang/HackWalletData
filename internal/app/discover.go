package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// discover finds each selected browser's user data dir, keeping only the profiles where a supported wallet keeps
// storage. A browser whose data cannot be read becomes an error result, so it is reported rather than taken as
// absent.
func discover(options ArchiveOptions) ([]browser.UserDataDir, []Result) {
	var (
		dirs   []browser.UserDataDir
		failed []Result
	)
	for _, b := range options.Browsers {
		found, err := discoverBrowser(b, options.UserDataDir)
		dirs = append(dirs, withWalletStorage(found)...)
		if err != nil {
			failed = append(failed, Result{Browser: b.Name, Outcome: OutcomeError, Err: err})
		}
	}
	return dirs, failed
}

func discoverBrowser(b browser.Browser, userDataDir string) ([]browser.UserDataDir, error) {
	e, err := engineOf(b)
	if err != nil {
		return nil, err
	}
	return e.discover(b, userDataDir)
}

// withWalletStorage drops profiles where no supported wallet keeps storage, but keeps unreadable ones.
func withWalletStorage(dirs []browser.UserDataDir) []browser.UserDataDir {
	var kept []browser.UserDataDir
	for _, dir := range dirs {
		var profiles []browser.Profile
		for _, profile := range dir.Profiles {
			if hasWalletStorage(dir, profile) {
				profiles = append(profiles, profile)
			}
		}
		if len(profiles) > 0 {
			dir.Profiles = profiles
			kept = append(kept, dir)
		}
	}
	return kept
}

func hasWalletStorage(dir browser.UserDataDir, profile browser.Profile) bool {
	for _, w := range wallet.All() {
		if _, ok, err := locate(dir, profile, w); ok || err != nil {
			return true
		}
	}
	return false
}
