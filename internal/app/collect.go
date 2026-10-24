package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/slimwang/HackWalletData/internal/bundle"
	"github.com/slimwang/HackWalletData/internal/collector/chrome"
	"github.com/slimwang/HackWalletData/internal/types"
	"github.com/slimwang/HackWalletData/internal/wallet"
)

func runCollect(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("collect", stderr, func() {
		fmt.Fprintln(stderr, "Usage: HackWalletData [collect] [-o Vaults.hwd] [--chrome-user-data-dir path]")
	})
	output := "Vaults.hwd"
	var userDataDir string
	flags.StringVar(&output, "o", output, "output .hwd path")
	flags.StringVar(&output, "output", output, "output .hwd path")
	flags.StringVar(&userDataDir, "chrome-user-data-dir", "", "collect from this Chrome user data directory instead of the installed default")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "collect accepts no positional arguments")
		return 2
	}

	extensions := make(map[string]chrome.ExtensionLocation)
	for _, supported := range wallet.All() {
		extensions[supported.Name()] = chrome.ExtensionLocation{ID: supported.ExtensionID(), Storage: supported.Storage()}
	}
	targets, collectionWarnings, cleanup, err := collectTargets(context.Background(), userDataDir, extensions)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	defer func() {
		if err := cleanup(); err != nil {
			fmt.Fprintf(stderr, "[WARN] temporary copy cleanup failed: %v\n", err)
		}
	}()

	warnings := make([]types.Warning, 0, len(collectionWarnings))
	for _, warning := range collectionWarnings {
		warnings = append(warnings, types.Warning{Code: warning.Code, Message: warning.Message})
		fmt.Fprintf(stderr, "[WARN] %s\n", warning.Message)
	}
	vaults, extractionWarnings := extractVaults(targets, stderr)
	warnings = append(warnings, extractionWarnings...)
	if len(vaults) == 0 {
		fmt.Fprintln(stderr, "[ERROR] no supported wallet Vault was extracted from Chrome")
		return 1
	}
	result := bundle.New(Build.Version, vaults, warnings)
	if err := bundle.Write(output, result); err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote %d vault(s) to %s\n", len(vaults), output)
	if len(warnings) > 0 {
		return 3
	}
	return 0
}

func collectTargets(ctx context.Context, userDataDir string, extensions map[string]chrome.ExtensionLocation) ([]chrome.CollectedTarget, []types.Warning, func() error, error) {
	if userDataDir != "" {
		return chrome.CollectFromBase(ctx, userDataDir, extensions)
	}
	return chrome.Collect(ctx, extensions)
}

func extractVaults(targets []chrome.CollectedTarget, stderr io.Writer) ([]types.VaultRecord, []types.Warning) {
	var vaults []types.VaultRecord
	var warnings []types.Warning
	for _, target := range targets {
		extracted, extractionWarnings, err := extractTarget(target)
		if err != nil {
			warning := types.Warning{
				Code:    "extraction_failed",
				Message: fmt.Sprintf("%s/%s/%s extraction failed: %v", target.Browser, target.Profile, target.Wallet, err),
			}
			warnings = append(warnings, warning)
			fmt.Fprintf(stderr, "[WARN] %s\n", warning.Message)
			continue
		}
		vaults = append(vaults, extracted...)
		warnings = append(warnings, extractionWarnings...)
	}
	return vaults, warnings
}

func extractTarget(target chrome.CollectedTarget) ([]types.VaultRecord, []types.Warning, error) {
	supported, ok := wallet.Lookup(target.Wallet)
	if !ok {
		return nil, nil, fmt.Errorf("unsupported collected wallet %q", target.Wallet)
	}
	return supported.Extract(target.TempDir, target.Browser, target.Profile)
}
