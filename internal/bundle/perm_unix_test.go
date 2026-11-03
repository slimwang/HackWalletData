//go:build !windows

package bundle

import (
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
)

// assertOwnerOnly checks the owner-only mode the bundle writer sets.
func assertOwnerOnly(t *testing.T, info fs.FileInfo) {
	t.Helper()
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
}
