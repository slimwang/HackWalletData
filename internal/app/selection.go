package app

import (
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// all is the -b and -w value that selects every browser or wallet.
const all = "all"

func selectsAll(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || strings.EqualFold(value, all)
}

// selectBrowsers resolves -b to this OS's browsers: every one for all, else the one named.
func selectBrowsers(value string) ([]browser.Browser, error) {
	if selectsAll(value) {
		return browser.Supported(), nil
	}
	b, ok := browser.Lookup(strings.ToLower(strings.TrimSpace(value)))
	if !ok {
		return nil, Usagef("unknown browser %q, available: %s|%s", value, all, strings.Join(browser.Names(), "|"))
	}
	return []browser.Browser{b}, nil
}

// selectWallets keeps a repeated wallet once and in registry order, so the bundle never depends on how -w was typed.
func selectWallets(value string) ([]wallet.Wallet, error) {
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
	for _, w := range wallet.All() {
		if wanted[w.Name] {
			wallets = append(wallets, w)
		}
	}
	return wallets, nil
}
