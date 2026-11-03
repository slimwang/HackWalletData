// Command hack-wallet-data collects encrypted browser-extension wallet vaults
// into a .hwd bundle and recovers mnemonics from it offline. Collection and
// recovery are separate commands joined by the bundle; there is no combined
// find-and-decrypt command (RFC-001).
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Build information, injected by the justfile and goreleaser through -ldflags;
// each falls back to the module's build info, then to "dev" (RFC-006 §1.6).
var (
	ldflagVersion   = ""
	ldflagCommit    = ""
	ldflagBuildDate = ""
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
