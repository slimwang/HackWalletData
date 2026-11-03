package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
)

func newInspectCmd(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:     "inspect <bundle.hwd>",
		Short:   "Validate a bundle and describe every vault without a password",
		Example: "  hack-wallet-data inspect wallet-data.hwd",
		Args:    exactOneArg("<bundle.hwd>"),
		RunE: func(_ *cobra.Command, args []string) error {
			report, err := app.Inspect(args[0])
			if len(report.Vaults) > 0 {
				data, jsonErr := report.JSON()
				if jsonErr != nil {
					return jsonErr
				}
				fmt.Fprint(stdout, string(data))
			}
			return err
		},
	}
}
