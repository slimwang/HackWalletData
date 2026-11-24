package main

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/slimwang/hackwalletdata/internal/bundle"
)

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version, commit, and build information",
		Args:  noArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			version, commit, buildDate := versionInfo()
			fmt.Fprintf(command.OutOrStdout(), "hack-wallet-data %s\ncommit:   %s\nbuilt:    %s\ngo:       %s\nplatform: %s/%s\nbundle:   schema v%d\n",
				version, commit, buildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH, bundle.SchemaVersion)
			return nil
		},
	}
}

// versionInfo resolves the build stamp: ldflags first, then the module's build
// info (a tag or pseudo-version, and the VCS revision and time), then "dev".
func versionInfo() (version, commit, buildDate string) {
	version, commit, buildDate = ldflagVersion, ldflagCommit, ldflagBuildDate
	info, ok := debug.ReadBuildInfo()
	if ok {
		if version == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				if commit == "" && len(setting.Value) >= 8 {
					commit = setting.Value[:8]
				}
			case "vcs.time":
				if buildDate == "" {
					buildDate = setting.Value
				}
			}
		}
	}
	return orDev(version), orUnknown(commit), orUnknown(buildDate)
}

func orDev(value string) string {
	if value == "" {
		return "dev"
	}
	return value
}

func orUnknown(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}
