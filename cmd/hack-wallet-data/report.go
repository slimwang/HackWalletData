package main

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/export"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/recovery"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// printSummary shows the rows the bundle keeps as a table. It is not part of the output, so failing to print it never
// fails the run.
func printSummary(stderr io.Writer, rows []bundle.SummaryRow) {
	table := tabwriter.NewWriter(stderr, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Browser\tProfile\tWallet\tResult\tVaults\tDetail")
	for _, row := range rows {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%d\t%s\n",
			row.Browser, orDash(row.Profile), orDash(row.Wallet), row.Outcome, row.Vaults, summaryDetail(row))
	}
	if err := table.Flush(); err != nil {
		log.Warnf("print summary: %v", err)
	}
}

// printInspection prints the report as JSON, or as a table with one row per key derivation, so that vaults of
// unrelated formats compare side by side. In the table, a vault that did not parse is a warning instead of a row.
func printInspection(stdout io.Writer, report app.InspectReport, asJSON bool) error {
	if asJSON {
		return export.WriteJSON(stdout, report)
	}
	fmt.Fprintf(stdout, "Bundle schema %d, written by hack-wallet-data %s: %d vault(s)\n\n",
		report.SchemaVersion, report.ToolVersion, len(report.Vaults))
	table := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Vault\tWallet\tProfile\tAuth\tKDF\tCost\tSource\tLayer")
	for _, inspected := range report.Vaults {
		if inspected.Description == nil {
			log.Warnf("%s/%s could not be parsed: %s", inspected.Wallet, inspected.ID, inspected.Error)
			continue
		}
		identity := fmt.Sprintf("%s\t%s\t%s/%s\t%s",
			inspected.ID, inspected.Wallet, inspected.Browser, inspected.Profile, inspected.Authentication)
		if len(inspected.Layers) == 0 {
			fmt.Fprintf(table, "%s\t-\t-\t-\t-\n", identity)
		}
		for _, layer := range inspected.Layers {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", identity, layer.KDF.Algorithm, kdfCost(layer.KDF), layer.KDF.Params, layer.Name)
			identity = "\t\t\t"
		}
	}
	return table.Flush()
}

// kdfCost reads as the parameters a wallet records: an iteration count for PBKDF2; N, r, and p for scrypt.
func kdfCost(kdf vault.KDF) string {
	if kdf.Algorithm == vault.Scrypt {
		return fmt.Sprintf("N=%d r=%d p=%d", kdf.N, kdf.R, kdf.P)
	}
	return fmt.Sprintf("%d iterations", kdf.Iterations)
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func summaryDetail(row bundle.SummaryRow) string {
	switch {
	case row.Detail != "":
		return row.Detail
	case len(row.Skipped) == 1:
		return "1 entry skipped: " + row.Skipped[0]
	case len(row.Skipped) > 1:
		return fmt.Sprintf("%d entries skipped, first: %s", len(row.Skipped), row.Skipped[0])
	default:
		return ""
	}
}

// printRestoreFailures says why each vault was not recovered. Every candidate rejected has two possible causes, and
// both are named, since a wallet that changed a key-derivation parameter rejects the right password too.
func printRestoreFailures(summary app.RestoreSummary) {
	for _, restored := range summary.Vaults {
		if restored.Err == nil {
			continue
		}
		record := restored.Record
		if unsupported, ok := errors.AsType[*vault.UnsupportedAuthenticationError](restored.Err); ok {
			log.Warnf("%s/%s recovery skipped: %v", record.Wallet, record.ID, unsupported)
			continue
		}
		log.Warnf("%s/%s was not recovered: %v", record.Wallet, record.ID, restored.Err)
		if errors.Is(restored.Err, recovery.ErrNoCandidateMatched) {
			log.Warnf("  no candidate decrypted it; either the password is absent from the list, "+
				"or %s changed a key-derivation parameter this build does not follow", record.Wallet)
			if registered, ok := wallet.Lookup(record.Wallet); ok && registered.BindsToDevice {
				log.Warnf("  %s can bind a vault to the machine that wrote it; "+
					"archiving the profile on another machine records the wrong device facts", record.Wallet)
			}
		}
	}
}
