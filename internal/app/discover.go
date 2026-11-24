package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// Discovery is every user data dir that holds wallet storage, and each browser whose data could not be read, which
// is reported rather than taken as absence.
type Discovery struct {
	Dirs        []browser.UserDataDir
	DirFailures []DirFailure
}

func discover(browsers []browser.Browser, profilePath string) Discovery {
	var discovery Discovery
	for _, targetBrowser := range browsers {
		dirs, err := discoverBrowser(targetBrowser, profilePath)
		discovery.Dirs = append(discovery.Dirs, dropProfilesWithoutStorage(dirs)...)
		if err != nil {
			discovery.DirFailures = append(discovery.DirFailures, DirFailure{Browser: targetBrowser.Name, Err: err})
		}
	}
	return discovery
}

// dropProfilesWithoutStorage drops the profiles where no supported wallet keeps storage, and a dir left with none. It
// keeps a profile whose storage cannot be checked, so the failure is reported.
func dropProfilesWithoutStorage(dirs []browser.UserDataDir) []browser.UserDataDir {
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
	for _, supported := range wallet.All() {
		if _, present, err := locateStorage(dir, profile, supported); present || err != nil {
			return true
		}
	}
	return false
}
