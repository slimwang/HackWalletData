package main

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/recovery"
	"github.com/slimwang/hackwalletdata/internal/vault"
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
		}
	}
}
