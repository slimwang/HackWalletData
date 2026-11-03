//go:build !windows

package main

import (
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
)

func assertOwnerOnly(t *testing.T, info fs.FileInfo) {
	t.Helper()
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
}
