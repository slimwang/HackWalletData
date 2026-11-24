package browser

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChromeIsSupportedOnEveryReleasePlatform(t *testing.T) {
	assert.Equal(t, []string{"chrome"}, Names())
	chrome, ok := Lookup("chrome")
	require.True(t, ok)
	assert.Equal(t, Chromium, chrome.Base)
	_, ok = Lookup("netscape")
	assert.False(t, ok)
}

func TestDefaultUserDataDirPathMatchesChromeOnThisOS(t *testing.T) {
	chrome, ok := Lookup("chrome")
	require.True(t, ok)
	want := map[string]string{
		"darwin":  filepath.Join("Library", "Application Support", "Google", "Chrome"),
		"linux":   "google-chrome",
		"windows": filepath.Join("Google", "Chrome", "User Data"),
	}[runtime.GOOS]

	got, err := chrome.DefaultUserDataDirPath()

	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(got), got)
	assert.Equal(t, want, got[len(got)-len(want):])
}
