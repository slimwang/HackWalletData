package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

const all = "all"

func selectsAll(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || strings.EqualFold(value, all)
}

func parseBrowsers(value string) ([]browser.Browser, error) {
	if selectsAll(value) {
		return browser.Supported(), nil
	}
	named, ok := browser.Lookup(strings.ToLower(strings.TrimSpace(value)))
	if !ok {
		return nil, Usagef("unknown browser %q, available: %s|%s", value, all, strings.Join(browser.Names(), "|"))
	}
	return []browser.Browser{named}, nil
}

func parseWallets(value string) ([]wallet.Wallet, error) {
	if selectsAll(value) {
		return wallet.All(), nil
	}
	wanted := make(map[string]bool)
	for name := range strings.SplitSeq(value, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if _, ok := wallet.Lookup(name); !ok {
			return nil, Usagef("unknown wallet %q, available: %s|%s", name, all, strings.Join(wallet.Names(), "|"))
		}
		wanted[name] = true
	}
	if len(wanted) == 0 {
		return nil, Usagef("no wallets selected")
	}
	var wallets []wallet.Wallet
	for _, supported := range wallet.All() {
		if wanted[supported.Name] {
			wallets = append(wallets, supported)
		}
	}
	return wallets, nil
}

func parseProfilePath(path string, browserNamed bool) (string, error) {
	if path == "" {
		return "", nil
	}
	if !browserNamed {
		return "", Usagef("-p needs a single -b; collecting the operator's own profile is never implied")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("profile path: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("profile path %s: not a directory", path)
	}
	return path, nil
}

func checkBundlePath(path string) error {
	if path == "" {
		return Usagef("-o needs a bundle path")
	}
	if err := checkAbsent(path); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("output dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("output dir %s: not a directory", parent)
	}
	return nil
}

func checkAbsent(path string) error {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return fmt.Errorf("output file already exists: %s", path)
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("output %s: %w", path, err)
	}
}
