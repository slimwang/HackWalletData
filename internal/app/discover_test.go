package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/browser"
)

func TestDiscoverDropsProfilesWithoutWalletStorage(t *testing.T) {
	userDataDir := newUserDataDir(t)

	discovery := discover([]browser.Browser{chrome(t)}, userDataDir)

	assert.Empty(t, discovery.DirFailures)
	assert.Equal(t, []browser.UserDataDir{chromeDir(t, userDataDir, "Default")}, discovery.Dirs)
}

func TestDiscoverReportsAnUnreadableUserDataDir(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	discovery := discover([]browser.Browser{chrome(t)}, notADir)

	assert.Empty(t, discovery.Dirs)
	require.Len(t, discovery.DirFailures, 1)
	assert.Equal(t, "chrome", discovery.DirFailures[0].Browser)
	require.Error(t, discovery.DirFailures[0].Err)
}

func TestDiscoverBrowserRejectsABrowserWithoutABasePackage(t *testing.T) {
	_, err := discoverBrowser(browser.Browser{Name: "netscape"}, "")

	require.ErrorContains(t, err, "netscape: no base package")
}
