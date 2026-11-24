package main

import (
	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/export"
)

func newInspectCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "inspect <bundle.hwd>",
		Short:   "Validate a bundle and describe every vault without a password",
		Example: "  hack-wallet-data inspect wallet-data.hwd",
		Args:    exactOneArg("<bundle.hwd>"),
		RunE: func(command *cobra.Command, args []string) error {
			report, err := app.Inspect(args[0])
			if len(report.Vaults) > 0 {
				if printErr := export.WriteJSON(command.OutOrStdout(), report); printErr != nil {
					return printErr
				}
			}
			if err != nil {
				return err
			}
			if unparsed := report.Unparsed(); unparsed > 0 {
				return partialf("parsed %d of %d vault records", len(report.Vaults)-unparsed, len(report.Vaults))
			}
			return nil
		},
	}
}
