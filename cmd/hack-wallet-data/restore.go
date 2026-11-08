package main

import (
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

func newRestoreCmd(stdin *os.File, _ io.Writer) *cobra.Command {
	var flags app.RestoreFlags
	cmd := &cobra.Command{
		Use:   "restore <bundle.hwd>",
		Short: "Recover mnemonics from a bundle offline",
		Example: "  hack-wallet-data restore wallet-data.hwd --password-file passwords.txt\n" +
			"  hack-wallet-data restore wallet-data.hwd -w metamask,trust -f csv -d out",
		Args: exactOneArg("<bundle.hwd>"),
		RunE: func(cmd *cobra.Command, args []string) error {
			options, err := app.ValidateRestore(flags)
			if err != nil {
				return err
			}
			candidates, err := readCandidates(flags.Password, flags.PasswordFile, stdin, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			return app.Restore(cmd.Context(), args[0], options, candidates)
		},
	}
	f := cmd.Flags()
	f.StringVar(&flags.Password, "password", "", "one password candidate (lands in shell history; prefer --password-file)")
	f.StringVar(&flags.PasswordFile, "password-file", "", "file of password candidates, one per line")
	f.StringVarP(&flags.Wallet, "wallet", "w", "all", "restore only these wallets: all|"+strings.Join(wallet.Names(), "|"))
	f.StringVarP(&flags.Format, "format", "f", "json", "result format: json|csv")
	f.StringVarP(&flags.Dir, "dir", "d", "results", "result directory")
	f.IntVar(&flags.Workers, "workers", 0, "parallel attempts per vault; 0 uses every CPU")
	return cmd
}
