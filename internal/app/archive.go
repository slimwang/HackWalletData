package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

type ArchiveFlags struct {
	Browser     string
	ProfilePath string
	Wallet      string
	OutputPath  string
}

type ArchiveOptions struct {
	Browsers    []browser.Browser
	Wallets     []wallet.Wallet
	ProfilePath string
	BundlePath  string
	ToolVersion string
}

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

func Archive(ctx context.Context, options ArchiveOptions) (ArchiveSummary, error) {
	found := discover(options.Browsers, options.ProfilePath)
	summary := ArchiveSummary{DirFailures: found.DirFailures}
	if len(found.Dirs) == 0 {
		return summary, errors.New("no wallet extension storage found")
	}
	var records []bundle.Record
	for _, dir := range found.Dirs {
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
