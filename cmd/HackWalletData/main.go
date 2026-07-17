package main

import (
	"os"

	"github.com/slimwang/HackWalletData/internal/app"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
)

func main() {
	app.Build = app.BuildInfo{
		Version:   version,
		Commit:    commit,
		BuildTime: buildTime,
	}
	os.Exit(app.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
