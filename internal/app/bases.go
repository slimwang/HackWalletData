package app

import (
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/browser/chromium"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// discoverBrowser, like every function in this file, switches on the base here because the base packages import browser.
func discoverBrowser(targetBrowser browser.Browser, profilePath string) ([]browser.UserDataDir, error) {
	switch targetBrowser.Base {
	case browser.Chromium:
		return chromium.Discover(targetBrowser, profilePath)
	default:
		return nil, noBasePackage(targetBrowser)
	}
}

func locateStorage(
	dir browser.UserDataDir, profile browser.Profile, storedWallet wallet.Wallet,
) (relativePath string, present bool, err error) {
	switch dir.Browser.Base {
	case browser.Chromium:
		return chromium.LocateStorage(dir, profile, storedWallet.ExtensionID, storedWallet.Storage)
	default:
		return "", false, noBasePackage(dir.Browser)
	}
}

func openStorage(dir browser.UserDataDir, storageCopyPath string, kind browser.StorageKind) (*leveldb.DB, error) {
	switch dir.Browser.Base {
	case browser.Chromium:
		return chromium.OpenStorage(storageCopyPath, kind)
	default:
		return nil, noBasePackage(dir.Browser)
	}
}

func noBasePackage(unknown browser.Browser) error {
	return fmt.Errorf("%s: no base package", unknown.Name)
}
