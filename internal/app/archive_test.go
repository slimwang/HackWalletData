package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateArchive(t *testing.T) {
	userDataDir := t.TempDir()
	output := filepath.Join(t.TempDir(), "case.hwd")

	options, err := ValidateArchive(ArchiveFlags{Browser: " Chrome ", ProfilePath: userDataDir, Wallet: "trust, metamask,trust", Output: output})

	require.NoError(t, err)
	require.Len(t, options.Browsers, 1)
	assert.Equal(t, "chrome", options.Browsers[0].Name)
	assert.Equal(t, userDataDir, options.UserDataDir)
	assert.Equal(t, output, options.Output)
	require.Len(t, options.Wallets, 2)
	assert.Equal(t, "metamask", options.Wallets[0].Name, "wallets keep registry order")
	assert.Equal(t, "trust", options.Wallets[1].Name)
}

func TestValidateArchiveSelectsEveryBrowserByDefault(t *testing.T) {
	options, err := ValidateArchive(ArchiveFlags{Browser: "ALL", Output: filepath.Join(t.TempDir(), "case.hwd")})

	require.NoError(t, err)
	assert.NotEmpty(t, options.Browsers)
	assert.Empty(t, options.UserDataDir)
}

func TestValidateArchiveRejectsBadFlagsBeforeReadingAnyProfile(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.hwd")
	require.NoError(t, os.WriteFile(existing, nil, 0o600))
	output := filepath.Join(dir, "case.hwd")
	for _, testCase := range []struct {
		name  string
		flags ArchiveFlags
		usage bool
		want  string
	}{
		{"unknown browser", ArchiveFlags{Browser: "netscape", Output: output}, true, "unknown browser"},
		{"unknown wallet", ArchiveFlags{Wallet: "metamask,mystery", Output: output}, true, `unknown wallet "mystery"`},
		{"empty wallet list", ArchiveFlags{Wallet: " , ", Output: output}, true, "no wallets selected"},
		{"profile path with all", ArchiveFlags{ProfilePath: dir, Output: output}, true, "single -b"},
		{"missing profile path", ArchiveFlags{Browser: "chrome", ProfilePath: filepath.Join(dir, "missing"), Output: output}, false, "profile path"},
		{"profile path is a file", ArchiveFlags{Browser: "chrome", ProfilePath: existing, Output: output}, false, "not a directory"},
		{"no output", ArchiveFlags{}, true, "-o needs a bundle path"},
		{"existing output", ArchiveFlags{Output: existing}, false, "output file already exists"},
		{"missing output dir", ArchiveFlags{Output: filepath.Join(dir, "missing", "case.hwd")}, false, "output dir"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := ValidateArchive(testCase.flags)
			require.ErrorContains(t, err, testCase.want)
			_, isUsage := errors.AsType[*UsageError](err)
			assert.Equal(t, testCase.usage, isUsage)
		})
	}
}
