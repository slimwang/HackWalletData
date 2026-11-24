package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// ArchiveFlags are archive's command-line values as cobra parsed them.
type ArchiveFlags struct {
	Browser     string
	ProfilePath string
	Wallet      string
	OutputPath  string
}

// ArchiveOptions are archive's validated inputs.
type ArchiveOptions struct {
	Browsers    []browser.Browser
	Wallets     []wallet.Wallet
	ProfilePath string // a user data dir or one profile in it, for the one browser -b names; "" reads the default
	BundlePath  string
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
// error means none was, or is a PartialError when the bundle was written beside a failed extraction.
func Archive(ctx context.Context, options ArchiveOptions, toolVersion string) (Summary, error) {
	discovery := discover(options.Browsers, options.ProfilePath)
	summary := Summary{DirFailures: discovery.DirFailures}
	if len(discovery.Dirs) == 0 {
		return summary, errors.New("no wallet extension storage found")
	}
	var records []vault.Record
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
	if err := bundle.Write(options.BundlePath, bundle.New(toolVersion, records, summary.Rows())); err != nil {
		return summary, err
	}
	log.Infof("Archived %d vault(s) to %s", len(records), options.BundlePath)
	if failures := summary.failures(); failures > 0 {
		return summary, Partialf("%d extraction(s) failed or partial; see the summary", failures)
	}
	return summary, nil
}
