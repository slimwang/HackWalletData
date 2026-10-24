//go:build windows

package bundle

import (
	"io/fs"
	"testing"
)

// assertOwnerOnly is a no-op on Windows, which carries no Unix permission bits;
// Go reports 0666 there regardless of the mode passed to Chmod.
func assertOwnerOnly(t *testing.T, _ fs.FileInfo) {
	t.Helper()
}
