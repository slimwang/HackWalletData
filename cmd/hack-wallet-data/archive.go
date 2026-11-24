package main

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

func newArchiveCommand() *cobra.Command {
	var flags app.ArchiveFlags
	command := &cobra.Command{
		Use:   "archive",
		Short: "Collect located wallet vaults into one .hwd bundle",
		Example: "  hack-wallet-data archive\n" +
			"  hack-wallet-data archive -b chrome -p /path/to/user-data-dir -o case.hwd",
		Args: noArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runArchive(command.Context(), command.ErrOrStderr(), flags)
		},
	}
	command.Flags().StringVarP(&flags.Browser, "browser", "b", "all", "target browser: all|"+strings.Join(browser.Names(), "|"))
	command.Flags().StringVarP(&flags.ProfilePath, "profile-path", "p", "",
		"user data dir, or a profile dir from chrome://version; requires a single -b")
	command.Flags().StringVarP(&flags.Wallet, "wallet", "w", "all", "wallets: all|"+strings.Join(wallet.Names(), "|"))
	command.Flags().StringVarP(&flags.OutputPath, "output", "o", "wallet-data.hwd", "bundle path; refuses to overwrite")
	return command
}

func runArchive(ctx context.Context, stderr io.Writer, flags app.ArchiveFlags) error {
	options, err := app.ValidateArchive(flags)
	if err != nil {
		return err
	}
	options.ToolVersion, _, _ = versionInfo()
	summary, err := app.Archive(ctx, options)
	if err == nil {
		log.Infof("Archived %d vault(s) to %s", summary.Vaults(), options.BundlePath)
	}
	if rows := summary.Rows(); ctx.Err() == nil && len(rows) > 0 {
		printSummary(stderr, rows)
	}
	if err != nil {
		return err
	}
	if failures := summary.Failures(); failures > 0 {
		return partialf("%d extraction(s) failed or partial; see the summary", failures)
	}
	return nil
}
