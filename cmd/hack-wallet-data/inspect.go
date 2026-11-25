package main

import (
	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
)

func newInspectCommand() *cobra.Command {
	var asJSON bool
	command := &cobra.Command{
		Use:     "inspect <bundle.hwd>",
		Short:   "Validate a bundle and describe every vault without a password",
		Example: "  hack-wallet-data inspect wallet-data.hwd\n  hack-wallet-data inspect wallet-data.hwd --json",
		Args:    exactOneArg("<bundle.hwd>"),
		RunE: func(command *cobra.Command, args []string) error {
			report, err := app.Inspect(args[0])
			if len(report.Vaults) > 0 {
				if printErr := printInspection(command.OutOrStdout(), report, asJSON); printErr != nil {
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
	command.Flags().BoolVar(&asJSON, "json", false, "print the whole report as JSON instead of a table")
	return command
}
