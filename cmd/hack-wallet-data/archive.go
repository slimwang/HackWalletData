package main

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/output"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

func newArchiveCmd() *cobra.Command {
	var flags app.ArchiveFlags
	cmd := &cobra.Command{
		Use:   "archive",
		Short: "Collect located wallet vaults into one .hwd bundle",
		Example: "  hack-wallet-data archive\n" +
			"  hack-wallet-data archive -b chrome -p /path/to/user-data-dir -o case.hwd",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runArchive(cmd.Context(), cmd.ErrOrStderr(), flags)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&flags.Browser, "browser", "b", "all", "target browser: all|"+strings.Join(browser.Names(), "|"))
	f.StringVarP(&flags.ProfilePath, "profile-path", "p", "", "user data dir, or a profile dir from chrome://version; requires a single -b")
	f.StringVarP(&flags.Wallet, "wallet", "w", "all", "wallets: all|"+strings.Join(wallet.Names(), "|"))
	f.StringVarP(&flags.OutputPath, "output", "o", "wallet-data.hwd", "bundle path; refuses to overwrite")
	return cmd
}

func runArchive(ctx context.Context, stderr io.Writer, flags app.ArchiveFlags) error {
	options, err := app.ValidateArchive(flags)
	if err != nil {
		return err
	}
	version, _, _ := versionInfo()
	summary, err := app.Archive(ctx, options, version)
	if rows := summary.Rows(); ctx.Err() == nil && len(rows) > 0 {
		if printErr := output.WriteSummary(stderr, rows); printErr != nil {
			log.Warnf("print summary: %v", printErr)
		}
	}
	return err
}
