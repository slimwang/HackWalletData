package app

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

var Build = BuildInfo{Version: "dev", Commit: "unknown", BuildTime: "unknown"}

func Run(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runCollect(nil, stdout, stderr)
	}
	if args[0] == "-h" || args[0] == "--help" {
		printRootUsage(stdout)
		return 0
	}
	switch args[0] {
	case "collect":
		return runCollect(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "recover":
		return runRecover(args[1:], stdin, stdout, stderr)
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "version accepts no arguments")
			return 2
		}
		fmt.Fprintf(stdout, "HackWalletData %s\ncommit: %s\nbuilt: %s\ngo: %s\nplatform: %s/%s\n",
			Build.Version, Build.Commit, Build.BuildTime, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return runCollect(args, stdout, stderr)
		}
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func newFlagSet(name string, stderr io.Writer, usage func()) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = usage
	return flags
}

func printRootUsage(output io.Writer) {
	fmt.Fprintln(output, "Usage:")
	fmt.Fprintln(output, "  HackWalletData [collect options]")
	fmt.Fprintln(output, "  HackWalletData collect [options]")
	fmt.Fprintln(output, "  HackWalletData inspect <Vaults.hwd>")
	fmt.Fprintln(output, "  HackWalletData recover [options] <Vaults.hwd>")
	fmt.Fprintln(output, "  HackWalletData version")
}
