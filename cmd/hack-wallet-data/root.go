package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/log"
)

// Exit codes, which scripts rely on.
const (
	exitOK      = 0 // complete success
	exitFailure = 1 // failed with no valid result
	exitUsage   = 2 // command-line misuse
	exitPartial = 3 // a valid result beside a failure
)

// run builds the command tree, executes it, and maps the result to an exit code. It is the single testable seam
// over the cobra wiring.
func run(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	log.SetOutput(stderr)
	root := newRootCommand(stdin)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitOK
	}
	if _, ok := errors.AsType[*partialError](err); ok {
		log.Warnf("%v", err)
		return exitPartial
	}
	log.Errorf("%v", err)
	if _, ok := errors.AsType[*app.UsageError](err); ok {
		return exitUsage
	}
	return exitFailure
}

// partialError marks a command that produced its result beside a failure; run maps it to exitPartial.
type partialError struct{ message string }

func (e *partialError) Error() string { return e.message }

func partialf(format string, args ...any) error {
	return &partialError{message: fmt.Sprintf(format, args...)}
}

// unknownCommand replaces cobra's own check, whose plain error could only be told apart by its text.
func unknownCommand(command *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if suggestions := command.SuggestionsFor(args[0]); len(suggestions) > 0 {
		return app.Usagef("unknown command %q for %q; did you mean %s?", args[0], command.CommandPath(), strings.Join(suggestions, " or "))
	}
	return app.Usagef("unknown command %q for %q", args[0], command.CommandPath())
}

// newRootCommand builds the command tree. Commands write to cobra's out and err streams, which run sets; only restore
// reads stdin, whose terminal it needs for the password prompt.
func newRootCommand(stdin *os.File) *cobra.Command {
	var verbose bool
	root := &cobra.Command{
		Use:   "hack-wallet-data",
		Short: "Collect and recover encrypted browser-extension wallet data",
		Long: `hack-wallet-data collects encrypted browser-extension wallet vaults into a
.hwd bundle on the origin host, then inspects and recovers mnemonics from that
bundle offline on the analyst host.

For authorized security research and defensive wallet recovery only.`,
		Args:          unknownCommand,
		RunE:          func(command *cobra.Command, _ []string) error { return command.Help() },
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRun: func(*cobra.Command, []string) {
			log.SetVerbose(verbose)
			version, commit, _ := versionInfo()
			log.Debugf("hack-wallet-data %s (%s), %s %s/%s", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		},
	}
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable debug logging")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return app.Usagef("%v", err) })
	root.CompletionOptions.HiddenDefaultCmd = true

	root.AddCommand(
		newArchiveCommand(),
		newInspectCommand(),
		newRestoreCommand(stdin),
		newVersionCommand(),
	)
	return root
}
