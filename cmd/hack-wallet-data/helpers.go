package main

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/log"
)

func report(writer io.Writer, summary app.Summary) {
	if err := app.Report(writer, summary); err != nil {
		log.Warnf("print summary: %v", err)
	}
}

// noArgs rejects any positional argument as a usage error.
func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return app.Usagef("%s accepts no positional arguments", cmd.Name())
	}
	return nil
}

// exactOneArg requires exactly one positional argument, named in the error.
func exactOneArg(label string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return app.Usagef("%s needs exactly one %s", cmd.Name(), label)
		}
		return nil
	}
}
