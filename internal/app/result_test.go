package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRelativeErrorNamesFilesRelativeToTheUserDataDir(t *testing.T) {
	userDataDir := filepath.Join(t.TempDir(), "User Data")
	storage := filepath.Join("Default", "Local Extension Settings", "extension-id")
	copied := filepath.Join(os.TempDir(), "hwd-snapshot-1", storage, "000003.ldb")
	err := fmt.Errorf("copy storage: %w", errors.Join(
		&fs.PathError{Op: "open", Path: filepath.Join(userDataDir, storage), Err: fs.ErrPermission},
		&fs.PathError{Op: "open", Path: copied, Err: fs.ErrPermission},
	))

	relative := relativeError(err, userDataDir)

	assert.NotContains(t, relative.Error(), userDataDir)
	assert.NotContains(t, relative.Error(), filepath.Clean(os.TempDir()))
	assert.Contains(t, relative.Error(), "copy storage: open "+storage+": permission denied")
	assert.ErrorIs(t, relative, fs.ErrPermission, "errors.Is still sees the cause")
}

func TestRelativeErrorKeepsAnErrorWithoutPaths(t *testing.T) {
	plain := errors.New("no vault in extension storage")

	assert.Equal(t, plain, relativeError(plain, t.TempDir()))
	assert.NoError(t, relativeError(nil, t.TempDir()))
}
