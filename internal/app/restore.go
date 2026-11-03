package app

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/recovery"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// RestoreFlags are the restore command's raw command-line values. The candidate
// source (--password/--password-file/prompt) is read by the command layer and
// passed to Restore, keeping terminal I/O out of the pipeline.
type RestoreFlags struct {
	Password     string
	PasswordFile string
	Wallet       string
	Format       string
	Dir          string
	Workers      int
}

// RestoreOptions are validated restore inputs.
type RestoreOptions struct {
	Wallets []wallet.Wallet
	Format  string
	Dir     string
	Workers int
}

// recoveredRow is one recovered mnemonic. The matched password is never written.
type recoveredRow struct {
	VaultID  string `json:"vault_id"`
	Wallet   string `json:"wallet"`
	Browser  string `json:"browser"`
	Profile  string `json:"profile"`
	Mnemonic string `json:"mnemonic"`
}

// ValidateRestore turns restore flags into options, failing before any bundle is read.
func ValidateRestore(flags RestoreFlags) (RestoreOptions, error) {
	if flags.Password != "" && flags.PasswordFile != "" {
		return RestoreOptions{}, Usagef("--password and --password-file are mutually exclusive")
	}
	format := strings.ToLower(strings.TrimSpace(flags.Format))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		return RestoreOptions{}, Usagef("unknown format %q, available: json|csv", flags.Format)
	}
	wallets, err := parseWallets(flags.Wallet)
	if err != nil {
		return RestoreOptions{}, err
	}
	dir := flags.Dir
	if dir == "" {
		dir = "results"
	}
	return RestoreOptions{Wallets: wallets, Format: format, Dir: dir, Workers: flags.Workers}, nil
}

// Restore reads the bundle, recovers the selected vaults against the candidates,
// and writes the mnemonics to the result directory. A failing vault never stops
// the others: it returns a PartialError when some vaults recover and some do not.
func Restore(ctx context.Context, path string, options RestoreOptions, candidates []string) error {
	loaded, err := bundle.Read(path)
	if err != nil {
		return err
	}
	records := filterVaults(loaded.Vaults, options.Wallets)
	if len(records) == 0 {
		return fmt.Errorf("bundle holds no vault for the selected wallets (have: %s)", bundleWallets(loaded.Vaults))
	}

	targets, failures := parseTargets(records)
	outcome, err := recovery.Run(ctx, targets, candidates, options.Workers)
	if err != nil {
		return err
	}
	outcome.Failures = append(failures, outcome.Failures...)
	reportFailures(outcome.Failures)
	if len(outcome.Matches) == 0 {
		return errors.New("no mnemonic was recovered")
	}
	rows := rowsFromMatches(outcome.Matches)
	if err := writeResults(options.Dir, options.Format, rows); err != nil {
		return err
	}
	log.Infof("wrote %d recovered mnemonic(s) to %s", len(rows), options.Dir)
	if len(outcome.Failures) > 0 {
		return Partialf("recovered %d vault(s); %d not recovered", len(outcome.Matches), len(outcome.Failures))
	}
	return nil
}

// parseTargets parses each vault once, before any candidate is tried; a vault that does not parse is a failure.
func parseTargets(records []vault.Record) ([]recovery.Target, []recovery.Failure) {
	var (
		targets  []recovery.Target
		failures []recovery.Failure
	)
	for _, record := range records {
		parsed, err := parseVault(record)
		if err != nil {
			failures = append(failures, recovery.Failure{Record: record, Err: err})
			continue
		}
		targets = append(targets, recovery.Target{Record: record, Vault: parsed})
	}
	return targets, failures
}

func filterVaults(records []vault.Record, wallets []wallet.Wallet) []vault.Record {
	wanted := make(map[string]bool, len(wallets))
	for _, supported := range wallets {
		wanted[supported.Name()] = true
	}
	var out []vault.Record
	for _, record := range records {
		if wanted[record.Wallet] {
			out = append(out, record)
		}
	}
	return out
}

func bundleWallets(records []vault.Record) string {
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

func reportFailures(failures []recovery.Failure) {
	for _, failure := range failures {
		if unsupported, ok := errors.AsType[*vault.UnsupportedAuthenticationError](failure.Err); ok {
			log.Warnf("%s/%s recovery skipped: %v", failure.Record.Wallet, failure.Record.ID, unsupported)
			continue
		}
		log.Warnf("%s/%s was not recovered: %v", failure.Record.Wallet, failure.Record.ID, failure.Err)
		if errors.Is(failure.Err, recovery.ErrNoCandidateMatched) {
			log.Warnf("  no candidate decrypted it; either the password is absent from the list, "+
				"or %s changed a key-derivation parameter this build does not follow", failure.Record.Wallet)
		}
	}
}

func rowsFromMatches(matches []recovery.Match) []recoveredRow {
	var rows []recoveredRow
	for _, match := range matches {
		for _, mnemonic := range match.Mnemonics {
			rows = append(rows, recoveredRow{
				VaultID: match.Record.ID, Wallet: match.Record.Wallet,
				Browser: match.Record.Browser, Profile: match.Record.Profile, Mnemonic: mnemonic,
			})
		}
	}
	return rows
}

// writeResults creates the result directory (0700) and writes one private,
// non-overwriting result file (0600), as every row is a wallet secret.
func writeResults(dir, format string, rows []recoveredRow) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name, encode := "mnemonic.json", encodeJSON
	if format == "csv" {
		name, encode = "mnemonic.csv", encodeCSV
	}
	data, err := encode(rows)
	if err != nil {
		return err
	}
	return bundle.WriteFile(filepath.Join(dir, name), data)
}

func encodeJSON(rows []recoveredRow) ([]byte, error) {
	return indentJSON(rows)
}

func encodeCSV(rows []recoveredRow) ([]byte, error) {
	records := [][]string{{"vault_id", "wallet", "browser", "profile", "mnemonic"}}
	for _, row := range rows {
		records = append(records, []string{row.VaultID, row.Wallet, row.Browser, row.Profile, row.Mnemonic})
	}
	var buffer strings.Builder
	writer := csv.NewWriter(&buffer)
	if err := writer.WriteAll(records); err != nil {
		return nil, err
	}
	return []byte(buffer.String()), nil
}
