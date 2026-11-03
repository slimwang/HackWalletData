package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	profilePath := t.TempDir()
	output := filepath.Join(t.TempDir(), "case.hwd")

	options, err := Validate(Flags{Browser: " Chrome ", ProfilePath: profilePath, Wallet: "trust, metamask,trust", Output: output})

	require.NoError(t, err)
	assert.Equal(t, "chrome", options.Browser)
	assert.Equal(t, profilePath, options.ProfilePath)
	assert.Equal(t, output, options.Output)
	require.Len(t, options.Wallets, 2)
	assert.Equal(t, "metamask", options.Wallets[0].Name(), "wallets keep registry order")
	assert.Equal(t, "trust", options.Wallets[1].Name())
}

func TestValidateRejectsBadFlagsBeforeReadingAnyProfile(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.hwd")
	require.NoError(t, os.WriteFile(existing, nil, 0o600))
	output := filepath.Join(dir, "case.hwd")
	for _, testCase := range []struct {
		name  string
		flags Flags
		usage bool
		want  string
	}{
		{"unknown browser", Flags{Browser: "netscape", Output: output}, true, "unknown browser"},
		{"unknown wallet", Flags{Wallet: "metamask,mystery", Output: output}, true, `unknown wallet "mystery"`},
		{"empty wallet list", Flags{Wallet: " , ", Output: output}, true, "no wallets selected"},
		{"profile path with all", Flags{ProfilePath: dir, Output: output}, true, "single -b"},
		{"missing profile path", Flags{Browser: "chrome", ProfilePath: filepath.Join(dir, "missing"), Output: output}, false, "profile path"},
		{"profile path is a file", Flags{Browser: "chrome", ProfilePath: existing, Output: output}, false, "not a directory"},
		{"no output", Flags{}, true, "-o needs a bundle path"},
		{"existing output", Flags{Output: existing}, false, "output file already exists"},
		{"missing output dir", Flags{Output: filepath.Join(dir, "missing", "case.hwd")}, false, "output dir"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := Validate(testCase.flags)
			require.ErrorContains(t, err, testCase.want)
			_, isUsage := errors.AsType[UsageError](err)
			assert.Equal(t, testCase.usage, isUsage)
		})
	}
}
