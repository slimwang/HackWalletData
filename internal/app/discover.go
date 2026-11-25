package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// discovery is every user data dir that holds wallet storage, and each browser whose data could not be read, which
// is reported rather than taken as absence.
type discovery struct {
	Dirs        []browser.UserDataDir
	DirFailures []DirFailure
}

func discover(browsers []browser.Browser, profilePath string) discovery {
	var found discovery
	for _, targetBrowser := range browsers {
		dirs, err := discoverBrowser(targetBrowser, profilePath)
		kept := dropProfilesWithoutStorage(dirs)
		for _, dir := range kept {
			log.Debugf("%s: %s holds wallet storage in %d profile(s)", targetBrowser.Name, dir.Path, len(dir.Profiles))
		}
		if len(kept) == 0 && err == nil {
			log.Debugf("%s: no profile holds wallet storage", targetBrowser.Name)
		}
		found.Dirs = append(found.Dirs, kept...)
		if err != nil {
			found.DirFailures = append(found.DirFailures, DirFailure{Browser: targetBrowser.Name, Err: err})
		}
	}
	return found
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
