// Package app runs the pipeline: Validate, Discover, NewPlan, Execute, and Report; then Inspect and Restore offline.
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

// UsageError is a command-line misuse; the command layer maps it to exit code 2.
type UsageError struct{ err error }

func (e UsageError) Error() string { return e.err.Error() }
func (e UsageError) Unwrap() error { return e.err }

// Usagef builds a UsageError with a formatted message.
func Usagef(format string, args ...any) UsageError {
	return UsageError{fmt.Errorf(format, args...)}
}

// PartialError marks a run that produced a valid result but also failed something; the command layer maps it
// to exit code 3.
type PartialError struct{ err error }

func (e PartialError) Error() string { return e.err.Error() }
func (e PartialError) Unwrap() error { return e.err }

// Partialf builds a PartialError with a formatted message.
func Partialf(format string, args ...any) PartialError {
	return PartialError{fmt.Errorf(format, args...)}
}

// Flags are the archive command's raw command-line values.
type Flags struct {
	Browser     string
	ProfilePath string
	Wallet      string
	Output      string
}

type Options struct {
	Browser     string // "all" or one Browser.Name
	Wallets     []wallet.Wallet
	ProfilePath string
	Output      string
}

// Validate checks every flag before any browser profile is read, so a bad flag fails fast.
func Validate(flags Flags) (Options, error) {
	browserName, err := parseBrowser(flags.Browser)
	if err != nil {
		return Options{}, err
	}
	wallets, err := parseWallets(flags.Wallet)
	if err != nil {
		return Options{}, err
	}
	profilePath, err := checkProfilePath(browserName, flags.ProfilePath)
	if err != nil {
		return Options{}, err
	}
	if err := checkOutput(flags.Output); err != nil {
		return Options{}, err
	}
	return Options{Browser: browserName, Wallets: wallets, ProfilePath: profilePath, Output: flags.Output}, nil
}

const allBrowsers = "all"

// parseBrowser accepts all or one of this OS's browser names.
func parseBrowser(value string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(value))
	if name == "" || name == allBrowsers {
		return allBrowsers, nil
	}
	for _, supportedBrowser := range browser.Supported() {
		if supportedBrowser.Name == name {
			return name, nil
		}
	}
	return "", Usagef("unknown browser %q, available: %s|%s", value, allBrowsers, strings.Join(browser.Names(), "|"))
}

// parseWallets keeps a repeated wallet once and in registry order, so the bundle never depends on how -w was typed.
func parseWallets(value string) ([]wallet.Wallet, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "all") {
		return wallet.All(), nil
	}
	wanted := make(map[string]bool)
	for name := range strings.SplitSeq(value, ",") {
		name = strings.TrimSpace(strings.ToLower(name))
		if name == "" {
			continue
		}
		if _, ok := wallet.Lookup(name); !ok {
			return nil, Usagef("unknown wallet %q, available: all|%s", name, wallet.Names())
		}
		wanted[name] = true
	}
	if len(wanted) == 0 {
		return nil, Usagef("no wallets selected")
	}
	var wallets []wallet.Wallet
	for _, supported := range wallet.All() {
		if wanted[supported.Name()] {
			wallets = append(wallets, supported)
		}
	}
	return wallets, nil
}

// checkProfilePath keeps -p only when one browser is named; with -b all it would apply one path to every browser.
func checkProfilePath(browserName, path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if browserName == allBrowsers {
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

// checkOutput fails before collection rather than after it: the bundle is never overwritten.
func checkOutput(path string) error {
	if path == "" {
		return Usagef("-o needs a bundle path")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("output file already exists: %s", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("output %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("output dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("output dir %s: not a directory", dir)
	}
	return nil
}
