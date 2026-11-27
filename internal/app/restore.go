package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/export"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/recovery"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

const DefaultOutputDir = "results"

type RestoreFlags struct {
	BundlePath string
	Wallet     string
	Format     string
	OutputDir  string
	Workers    int
}

type RestoreOptions struct {
	BundlePath string
	Wallets    []wallet.Wallet
	Format     export.Format
	OutputDir  string
	Workers    int
	Candidates []string
}

func ValidateRestore(flags RestoreFlags) (RestoreOptions, error) {
	format, err := export.ParseFormat(flags.Format)
	if err != nil {
		return RestoreOptions{}, Usagef("%v", err)
	}
	wallets, err := parseWallets(flags.Wallet)
	if err != nil {
		return RestoreOptions{}, err
	}
	outputDir := cmp.Or(flags.OutputDir, DefaultOutputDir)
	if err := checkAbsent(export.MnemonicPath(outputDir, format)); err != nil {
		return RestoreOptions{}, err
	}
	return RestoreOptions{
		BundlePath: flags.BundlePath, Wallets: wallets, Format: format, OutputDir: outputDir, Workers: flags.Workers,
	}, nil
}

type RestoredVault struct {
	Record    bundle.Record
	Mnemonics []string
	Err       error
}

type RestoreSummary struct {
	Vaults []RestoredVault
}

func (s RestoreSummary) Recovered() int {
	count := 0
	for _, restored := range s.Vaults {
		if restored.Err == nil {
			count++
		}
	}
	return count
}

func (s RestoreSummary) Mnemonics() int {
	count := 0
	for _, restored := range s.Vaults {
		count += len(restored.Mnemonics)
	}
	return count
}

func Restore(ctx context.Context, options RestoreOptions) (RestoreSummary, error) {
	loaded, err := readBundle(options.BundlePath)
	if err != nil {
		return RestoreSummary{}, err
	}
	records := selectRecords(loaded.Vaults, options.Wallets)
	if len(records) == 0 {
		return RestoreSummary{}, fmt.Errorf("bundle holds no vault for the selected wallets (have: %s)", walletNames(loaded.Vaults))
	}
	var summary RestoreSummary
	for _, record := range records {
		mnemonics, err := restoreVault(ctx, record, options)
		if stopped := ctx.Err(); stopped != nil {
			return summary, fmt.Errorf("recovery stopped: %w", stopped)
		}
		summary.Vaults = append(summary.Vaults, RestoredVault{Record: record, Mnemonics: mnemonics, Err: err})
	}
	rows := mnemonicRows(summary.Vaults)
	if len(rows) == 0 {
		return summary, errors.New("no mnemonic was recovered")
	}
	return summary, export.WriteMnemonics(options.OutputDir, options.Format, rows)
}

func restoreVault(ctx context.Context, record bundle.Record, options RestoreOptions) ([]string, error) {
	sealed, err := parseVault(record)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	mnemonics, err := recovery.Unlock(ctx, sealed, options.Candidates, options.Workers)
	log.Debugf("%s/%s: %d candidate(s), done in %s", record.Wallet, record.ID, len(options.Candidates),
		time.Since(started).Round(time.Millisecond))
	return mnemonics, err
}

func selectRecords(records []bundle.Record, wallets []wallet.Wallet) []bundle.Record {
	wanted := make(map[string]bool, len(wallets))
	for _, selected := range wallets {
		wanted[selected.Name] = true
	}
	var selected []bundle.Record
	for _, record := range records {
		if wanted[record.Wallet] {
			selected = append(selected, record)
		}
	}
	return selected
}

func walletNames(records []bundle.Record) string {
	seen := make(map[string]bool)
	var names []string
	for _, record := range records {
		if !seen[record.Wallet] {
			seen[record.Wallet] = true
			names = append(names, record.Wallet)
		}
	}
	return strings.Join(names, ", ")
}

func mnemonicRows(vaults []RestoredVault) []export.Mnemonic {
	var rows []export.Mnemonic
	for _, restored := range vaults {
		for _, mnemonic := range restored.Mnemonics {
			rows = append(rows, export.Mnemonic{
				VaultID: restored.Record.ID, Wallet: restored.Record.Wallet,
				Browser: restored.Record.Browser, Profile: restored.Record.Profile, Mnemonic: mnemonic,
			})
		}
	}
	return rows
}
