//go:build windows

package main

import (
	"io/fs"
	"testing"
)

// assertOwnerOnly is a no-op on Windows, which has no Unix permission bits: Go reports 0666 whatever the mode.
func assertOwnerOnly(t *testing.T, _ fs.FileInfo) {
	t.Helper()
}
