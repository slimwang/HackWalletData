package app

import (
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/browser/chromium"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// Discovery holds an error result per browser whose data could not be read, so it is reported, not taken as absence.
type Discovery struct {
	Dirs   []browser.UserDataDir
	Failed []Result
}

// Discover applies -p only when one browser is named.
func Discover(options Options) Discovery {
	var discovery Discovery
	for _, supportedBrowser := range browser.Supported() {
		if options.Browser != allBrowsers && supportedBrowser.Name != options.Browser {
			continue
		}
		var discoverOptions browser.DiscoverOptions
		if options.Browser != allBrowsers {
			discoverOptions.ProfilePath = options.ProfilePath
		}
		dirs, err := discover(supportedBrowser, discoverOptions)
		discovery.Dirs = append(discovery.Dirs, withWalletStorage(dirs)...)
		if err != nil {
			discovery.Failed = append(discovery.Failed, dirFailure(browser.UserDataDirID(supportedBrowser.Name), err))
		}
	}
	return discovery
}

// withWalletStorage drops profiles where no supported wallet keeps storage, but keeps unreadable ones.
func withWalletStorage(dirs []browser.UserDataDir) []browser.UserDataDir {
	var out []browser.UserDataDir
	for _, dir := range dirs {
		var profiles []browser.Profile
		for _, profile := range dir.Profiles {
			if hasWalletStorage(dir, profile) {
				profiles = append(profiles, profile)
			}
		}
		if len(profiles) > 0 {
			dir.Profiles = profiles
			out = append(out, dir)
		}
	}
	return out
}

func hasWalletStorage(dir browser.UserDataDir, profile browser.Profile) bool {
	for _, supported := range wallet.All() {
		if _, ok, err := locate(dir, profile, supported); ok || err != nil {
			return true
		}
	}
	return false
}

// discover dispatches on Base here, not in browser, because the base packages import browser.
func discover(supportedBrowser browser.Browser, options browser.DiscoverOptions) ([]browser.UserDataDir, error) {
	switch supportedBrowser.Base {
	case browser.Chromium:
		return chromium.Discover(supportedBrowser, options)
	default:
		return nil, fmt.Errorf("%s: no base package", supportedBrowser.Name)
	}
}
