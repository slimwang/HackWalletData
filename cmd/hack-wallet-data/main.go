package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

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
