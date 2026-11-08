package main

import (
	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/output"
)

func newInspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "inspect <bundle.hwd>",
		Short:   "Validate a bundle and describe every vault without a password",
		Example: "  hack-wallet-data inspect wallet-data.hwd",
		Args:    exactOneArg("<bundle.hwd>"),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := app.Inspect(args[0])
			if len(report.Vaults) > 0 {
				if printErr := output.WriteJSON(cmd.OutOrStdout(), report); printErr != nil {
					return printErr
				}
			}
			return err
		},
	}
}
