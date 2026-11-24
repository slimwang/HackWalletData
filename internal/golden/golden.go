// Package golden compares test output with files in the caller's testdata directory; HWD_UPDATE_GOLDEN=1 rewrites them.
package golden

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An environment variable, not a flag, so every package sees it and the test cache keys on it.
const updateEnv = "HWD_UPDATE_GOLDEN"

const testdataDir = "testdata"

// Assert fails the test unless got equals testdata/name byte for byte.
func Assert(t testing.TB, name, got string) {
	t.Helper()
	path := filepath.Join(testdataDir, name)
	if os.Getenv(updateEnv) == "1" {
		require.NoError(t, os.MkdirAll(testdataDir, 0o750))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o600))
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(want), got, "regenerate with: %s=1 go test ./... -run '%s'", updateEnv, t.Name())
}
