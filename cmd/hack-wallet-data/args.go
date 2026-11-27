package main

import (
	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
)

func noArgs(command *cobra.Command, args []string) error {
	if len(args) > 0 {
		return app.Usagef("%s accepts no positional arguments", command.Name())
	}
	return nil
}

func exactOneArg(label string) cobra.PositionalArgs {
	return func(command *cobra.Command, args []string) error {
		if len(args) != 1 {
			return app.Usagef("%s needs exactly one %s", command.Name(), label)
		}
		return nil
	}
}
