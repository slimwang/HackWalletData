package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/log"
)

// run builds the command tree, executes it, and maps the result to an exit code: 0 success, 1 failure with no
// valid result, 2 usage error, 3 partial success. It is the single testable seam over the cobra wiring.
func run(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	log.SetOutput(stderr)
	root := newRootCmd(stdin, stdout)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	if _, ok := errors.AsType[*app.PartialError](err); ok {
		log.Warnf("%v", err)
		return 3
	}
	log.Errorf("%v", err)
	if _, ok := errors.AsType[*app.UsageError](err); ok {
		return 2
	}
	return 1
}

// unknownCommand replaces cobra's own check, whose plain error could only be told apart by its text.
func unknownCommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if suggestions := cmd.SuggestionsFor(args[0]); len(suggestions) > 0 {
		return app.Usagef("unknown command %q for %q; did you mean %s?", args[0], cmd.CommandPath(), strings.Join(suggestions, " or "))
	}
	return app.Usagef("unknown command %q for %q", args[0], cmd.CommandPath())
}

func newRootCmd(stdin *os.File, stdout io.Writer) *cobra.Command {
	var verbose bool
	root := &cobra.Command{
		Use:   "hack-wallet-data",
		Short: "Collect and recover encrypted browser-extension wallet data",
		Long: `hack-wallet-data collects encrypted browser-extension wallet vaults into a
.hwd bundle on the origin host, then inspects and recovers mnemonics from that
bundle offline on the analyst host.

For authorized security research and defensive wallet recovery only.`,
		Args:          unknownCommand,
		RunE:          func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRun: func(*cobra.Command, []string) {
			if verbose {
				log.SetVerbose()
			}
		},
	}
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return app.Usagef("%v", err) })
	root.CompletionOptions.HiddenDefaultCmd = true

	root.AddCommand(
		newArchiveCmd(),
		newInspectCmd(stdout),
		newRestoreCmd(stdin, stdout),
		newVersionCmd(stdout),
	)
	return root
}
