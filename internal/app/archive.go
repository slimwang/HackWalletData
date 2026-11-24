package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// ArchiveFlags are archive's command-line values as cobra parsed them.
type ArchiveFlags struct {
	Browser     string
	ProfilePath string
	Wallet      string
	OutputPath  string
}

// ArchiveOptions are archive's validated inputs; the caller sets ToolVersion, which the bundle records.
type ArchiveOptions struct {
	Browsers    []browser.Browser
	Wallets     []wallet.Wallet
	ProfilePath string // a user data dir or one profile in it, for the one browser -b names; "" reads the default
	BundlePath  string
	ToolVersion string
}

// ValidateArchive checks every flag before any browser profile is read, so a bad flag fails fast.
func ValidateArchive(flags ArchiveFlags) (ArchiveOptions, error) {
	browsers, err := parseBrowsers(flags.Browser)
	if err != nil {
		return ArchiveOptions{}, err
	}
	wallets, err := parseWallets(flags.Wallet)
	if err != nil {
		return ArchiveOptions{}, err
	}
	profilePath, err := parseProfilePath(flags.ProfilePath, !selectsAll(flags.Browser))
	if err != nil {
		return ArchiveOptions{}, err
	}
	if err := checkBundlePath(flags.OutputPath); err != nil {
		return ArchiveOptions{}, err
	}
	return ArchiveOptions{Browsers: browsers, Wallets: wallets, ProfilePath: profilePath, BundlePath: flags.OutputPath}, nil
}

// Archive collects the selected wallets' vaults into one bundle at options.BundlePath, one user data dir at a time, so
// at most one dir's copies are on disk. Its summary holds every outcome, whether or not a bundle was written; its
// error means none was.
func Archive(ctx context.Context, options ArchiveOptions) (ArchiveSummary, error) {
	discovery := discover(options.Browsers, options.ProfilePath)
	summary := ArchiveSummary{DirFailures: discovery.DirFailures}
	if len(discovery.Dirs) == 0 {
		return summary, errors.New("no wallet extension storage found")
	}
	var records []bundle.Record
	for _, dir := range discovery.Dirs {
		if err := ctx.Err(); err != nil {
			return summary, fmt.Errorf("run stopped: %w", err)
		}
		results, extracted, err := runExtractions(ctx, dir, options.Wallets)
		summary.Results = append(summary.Results, results...)
		records = append(records, extracted...)
		if err != nil {
			return summary, err
		}
	}
	if len(records) == 0 {
		return summary, errors.New("no supported wallet vault was extracted")
	}
	return summary, bundle.Write(options.BundlePath, bundle.New(options.ToolVersion, records, summary.Rows()))
}
