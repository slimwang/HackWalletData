package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// ArchiveFlags are the archive command's raw command-line values.
type ArchiveFlags struct {
	Browser     string
	ProfilePath string
	Wallet      string
	Output      string
}

// ArchiveOptions are validated archive inputs.
type ArchiveOptions struct {
	Browsers    []browser.Browser
	Wallets     []wallet.Wallet
	UserDataDir string // read instead of the browser's default; set only when one browser is named
	Output      string
}

// ValidateArchive checks every flag before any browser profile is read, so a bad flag fails fast.
func ValidateArchive(flags ArchiveFlags) (ArchiveOptions, error) {
	browsers, err := selectBrowsers(flags.Browser)
	if err != nil {
		return ArchiveOptions{}, err
	}
	wallets, err := selectWallets(flags.Wallet)
	if err != nil {
		return ArchiveOptions{}, err
	}
	userDataDir, err := checkUserDataDir(flags.ProfilePath, selectsAll(flags.Browser))
	if err != nil {
		return ArchiveOptions{}, err
	}
	if err := checkOutput(flags.Output); err != nil {
		return ArchiveOptions{}, err
	}
	return ArchiveOptions{Browsers: browsers, Wallets: wallets, UserDataDir: userDataDir, Output: flags.Output}, nil
}

// checkUserDataDir keeps -p only when one browser is named; with -b all it would apply one path to every browser.
func checkUserDataDir(path string, allBrowsers bool) (string, error) {
	if path == "" {
		return "", nil
	}
	if allBrowsers {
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

// Archive collects the selected wallets' vaults into one bundle at options.Output. Its summary holds every result,
// whether or not a bundle was written; its error means none was, or is a PartialError when the bundle was written
// beside a failed extraction.
func Archive(ctx context.Context, options ArchiveOptions, toolVersion string) (Summary, error) {
	dirs, failed := discover(options)
	if len(dirs) == 0 {
		return Summary{Results: failed}, errors.New("no wallet extension storage found")
	}
	summary, records, err := execute(ctx, newPlan(dirs, failed, options.Wallets))
	if err != nil {
		return summary, err
	}
	if len(records) == 0 {
		return summary, errors.New("no supported wallet vault was extracted")
	}
	if err := bundle.Write(options.Output, bundle.New(toolVersion, records, summary.rows())); err != nil {
		return summary, err
	}
	log.Infof("Archived %d vault(s) to %s", len(records), options.Output)
	if failures := summary.failures(); failures > 0 {
		return summary, Partialf("%d extraction(s) failed or partial; see the summary", failures)
	}
	return summary, nil
}
