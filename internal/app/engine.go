package app

import (
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/browser/chromium"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// engine is what a browser's base package gives the pipeline.
type engine struct {
	discover    func(b browser.Browser, userDataDir string) ([]browser.UserDataDir, error)
	storagePath func(profile browser.Profile, extensionID string, kind browser.StorageKind) (string, error)
}

// engines is the one place a base package is wired in; it lives here because the base packages import browser.
var engines = map[browser.Base]engine{
	browser.Chromium: {discover: chromium.Discover, storagePath: chromium.StoragePath},
}

func engineOf(b browser.Browser) (engine, error) {
	e, ok := engines[b.Base]
	if !ok {
		return engine{}, fmt.Errorf("%s: no base package", b.Name)
	}
	return e, nil
}

// storagePath is where w's extension keeps its storage in profile: slash-separated, relative to dir.
func storagePath(dir browser.UserDataDir, profile browser.Profile, w wallet.Wallet) (string, error) {
	e, err := engineOf(dir.Browser)
	if err != nil {
		return "", err
	}
	return e.storagePath(profile, w.ExtensionID, w.Storage)
}
