package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

func newArchiveCmd() *cobra.Command {
	var flags app.Flags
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
	f.StringVarP(&flags.ProfilePath, "profile-path", "p", "", "user data directory; requires a single -b")
	f.StringVarP(&flags.Wallet, "wallet", "w", "all", "wallets: all|"+strings.Join(wallet.Names(), "|"))
	f.StringVarP(&flags.Output, "output", "o", "wallet-data.hwd", "bundle path; refuses to overwrite")
	return cmd
}

func runArchive(ctx context.Context, stderr io.Writer, flags app.Flags) error {
	options, err := app.Validate(flags)
	if err != nil {
		return err
	}
	discovery := app.Discover(options)
	if len(discovery.Dirs) == 0 {
		if len(discovery.Failed) > 0 {
			report(stderr, app.Summary{Results: discovery.Failed})
		}
		return errors.New("no wallet extension storage found")
	}
	version, _, _ := versionInfo()
	summary, err := app.Execute(ctx, app.NewPlan(discovery, options), options, version)
	if ctx.Err() == nil {
		report(stderr, summary)
	}
	return err
}
