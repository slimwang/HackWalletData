//go:build !windows

package bundle

import (
	"io/fs"
	"testing"
)

// assertOwnerOnly checks the owner-only mode the bundle writer sets.
func assertOwnerOnly(t *testing.T, info fs.FileInfo) {
	t.Helper()
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected permissions: %o", info.Mode().Perm())
	}
}
