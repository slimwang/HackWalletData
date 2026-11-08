package privatefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteCreatesAnOwnerOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "case.hwd")

	require.NoError(t, Write(path, []byte("sealed")))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "sealed", string(data))
	if runtime.GOOS != "windows" { // Windows has no Unix mode bits; Go reports 0666 whatever was set
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
	}
}

func TestWriteNeverReplacesAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.hwd")
	require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))

	require.ErrorContains(t, Write(path, []byte("second")), "already exists")

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "first", string(data))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "a refused write left a temporary file behind")
}

func TestWriteRefusesADanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs privileges on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "case.hwd")
	require.NoError(t, os.Symlink(filepath.Join(dir, "elsewhere"), path))

	require.ErrorContains(t, Write(path, []byte("sealed")), "already exists")
	_, err := os.Stat(filepath.Join(dir, "elsewhere"))
	require.ErrorIs(t, err, fs.ErrNotExist, "the write followed the symlink")
}

func TestWriteNeedsAPath(t *testing.T) {
	require.Error(t, Write("", []byte("sealed")))
}
