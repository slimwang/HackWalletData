package app

import (
	"fmt"
	"io"
	"text/tabwriter"
)

// Report prints a summary that is not part of the bundle and never changes the exit status.
func Report(writer io.Writer, summary Summary) error {
	table := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Browser\tProfile\tWallet\tResult\tVaults\tDetail")
	for _, result := range summary.Results {
		profile, walletName := "-", "-"
		if result.Profile != "" {
			profile = result.Profile
		}
		if result.Wallet != "" {
			walletName = result.Wallet
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%d\t%s\n", result.UserDataDirID, profile, walletName, result.Outcome, result.Count, detail(result))
	}
	return table.Flush()
}

func detail(result Result) string {
	switch {
	case result.Err != nil:
		return result.Err.Error()
	case len(result.Skipped) > 0:
		return fmt.Sprintf("%d record(s) skipped: %v", len(result.Skipped), result.Skipped[0])
	default:
		return ""
	}
}
