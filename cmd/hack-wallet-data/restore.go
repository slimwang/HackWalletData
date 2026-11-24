package main

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

func newRestoreCommand(stdin *os.File) *cobra.Command {
	var (
		flags     app.RestoreFlags
		passwords passwordFlags
	)
	command := &cobra.Command{
		Use:   "restore <bundle.hwd>",
		Short: "Recover mnemonics from a bundle offline",
		Example: "  hack-wallet-data restore wallet-data.hwd --password-file passwords.txt\n" +
			"  hack-wallet-data restore wallet-data.hwd -w metamask,trust -f csv -d out",
		Args: exactOneArg("<bundle.hwd>"),
		RunE: func(command *cobra.Command, args []string) error {
			flags.BundlePath = args[0]
			return runRestore(command.Context(), stdin, command.ErrOrStderr(), flags, passwords)
		},
	}
	addPasswordFlags(command, &passwords)
	command.Flags().StringVarP(&flags.Wallet, "wallet", "w", "all", "restore only these wallets: all|"+strings.Join(wallet.Names(), "|"))
	command.Flags().StringVarP(&flags.Format, "format", "f", "json", "result format: json|csv")
	command.Flags().StringVarP(&flags.OutputDir, "dir", "d", app.DefaultOutputDir, "result directory")
	command.Flags().IntVar(&flags.Workers, "workers", 0, "parallel attempts per vault; 0 uses every CPU")
	return command
}

// runRestore checks every flag before the password is read, so a bad flag never consumes stdin or prompts.
func runRestore(ctx context.Context, stdin *os.File, stderr io.Writer, flags app.RestoreFlags, passwords passwordFlags) error {
	if err := checkPasswordFlags(passwords); err != nil {
		return err
	}
	options, err := app.ValidateRestore(flags)
	if err != nil {
		return err
	}
	if options.Candidates, err = readCandidates(ctx, passwords, stdin, stderr); err != nil {
		return err
	}
	summary, err := app.Restore(ctx, options)
	printRestoreFailures(summary)
	if err != nil {
		return err
	}
	log.Infof("wrote %d recovered mnemonic(s) to %s", summary.Mnemonics(), options.OutputDir)
	if failed := len(summary.Vaults) - summary.Recovered(); failed > 0 {
		return partialf("recovered %d vault(s); %d not recovered", summary.Recovered(), failed)
	}
	return nil
}
