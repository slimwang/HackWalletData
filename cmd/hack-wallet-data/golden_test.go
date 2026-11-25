package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/golden"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/phantom"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

// screen is one command line and everything it printed, as the goldens record it.
func screen(args []string, code int, stdout, stderr string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = arg
		if arg == "" || strings.ContainsAny(arg, " \t") {
			quoted[i] = strconv.Quote(arg)
		}
	}
	return fmt.Sprintf("$ hack-wallet-data %s\n%s%s[exit %d]\n\n", strings.Join(quoted, " "), stdout, stderr, code)
}

func TestHelpGolden(t *testing.T) {
	var screens strings.Builder
	for _, args := range [][]string{{"-h"}, {"archive", "-h"}, {"inspect", "-h"}, {"restore", "-h"}, {"version", "-h"}} {
		code, stdout, stderr := runCLI(t, args...)
		screens.WriteString(screen(args, code, stdout, stderr))
	}
	golden.Assert(t, "help.golden", screens.String())
}

// Each line fails before any browser profile or bundle is read, so none depends on this machine.
func TestUsageErrorsGolden(t *testing.T) {
	var screens strings.Builder
	for _, args := range [][]string{
		{"nosuch"},
		{"archiv"},
		{"archive", "--nosuch"},
		{"archive", "extra"},
		{"archive", "-b", "nosuch"},
		{"archive", "-w", "metamask,nosuch"},
		{"archive", "-w", " , "},
		{"archive", "-p", "somewhere"},
		{"archive", "-o", ""},
		{"inspect"},
		{"inspect", "a.hwd", "b.hwd"},
		{"restore"},
		{"restore", "case.hwd", "--password", "p", "-f", "xml"},
		{"restore", "case.hwd", "--password", "p", "-w", "nosuch"},
		{"restore", "case.hwd", "--password", "p", "--password-file", "passwords.txt"},
		{"restore", "case.hwd"},
		{"version", "extra"},
	} {
		code, stdout, stderr := runCLI(t, args...)
		screens.WriteString(screen(args, code, stdout, stderr))
	}
	golden.Assert(t, "errors.golden", screens.String())
}

// volatileFields change with every run or build, so the goldens hold a placeholder instead.
var volatileFields = regexp.MustCompile(`"(created_at|tool_version)": "[^"]*"`)

// recorder runs commands and keeps their screens, with every temporary path replaced by its name.
type recorder struct {
	t       *testing.T
	paths   map[string]string
	screens strings.Builder
}

func (r *recorder) run(args ...string) int {
	r.t.Helper()
	code, stdout, stderr := runCLI(r.t, args...)
	r.screens.WriteString(r.mask(screen(args, code, stdout, stderr)))
	return code
}

// file records a written file under label, as its path separators differ by OS.
func (r *recorder) file(label, path string) {
	r.t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(r.t, err)
	r.screens.WriteString(r.mask("--- " + label + "\n" + string(data) + "\n"))
}

func (r *recorder) mask(text string) string {
	for path, name := range r.paths {
		text = strings.ReplaceAll(text, path, name)
	}
	return volatileFields.ReplaceAllString(text, `"$1": "<$1>"`)
}

func writeExtensionStorage(t *testing.T, userDataDir, extensionID string, entries map[string][]byte) {
	t.Helper()
	storage := filepath.Join(userDataDir, "Default", "Local Extension Settings", extensionID)
	require.NoError(t, os.MkdirAll(storage, 0o700))
	db, err := leveldb.OpenFile(storage, nil)
	require.NoError(t, err)
	for key, value := range entries {
		require.NoError(t, db.Put([]byte(key), value, nil))
	}
	require.NoError(t, db.Close())
}

// TestArchiveInspectRestoreGolden pins what a whole run prints and writes: two wallets with a vault beside four
// without one, archived, inspected, then restored in full and in part.
func TestArchiveInspectRestoreGolden(t *testing.T) {
	userDataDir := t.TempDir()
	metaMaskVault := makeTestVault(t, "metamask password", 10000)
	writeExtensionStorage(t, userDataDir, metamask.ExtensionID, map[string][]byte{
		"KeyringController": wallettest.JSON(t, map[string]string{"vault": string(metaMaskVault)}),
	})
	binanceVault := wallettest.KeyringVault(t, "binance password", wallettest.Keyrings(t, "hd", testMnemonic), 10000)
	writeExtensionStorage(t, userDataDir, binance.ExtensionID, map[string][]byte{
		"keyring-vault": wallettest.JSON(t, string(binanceVault)),
	})
	writeExtensionStorage(t, userDataDir, phantom.ExtensionID, map[string][]byte{"unrelated": []byte("{}")})
	require.NoError(t, os.MkdirAll(filepath.Join(userDataDir, "Profile 1"), 0o700))

	work := t.TempDir()
	bundlePath := filepath.Join(work, "case.hwd")
	bothPasswords := filepath.Join(work, "both.txt")
	require.NoError(t, os.WriteFile(bothPasswords, []byte("metamask password\nbinance password\n"), 0o600))
	metaMaskPassword := filepath.Join(work, "metamask.txt")
	require.NoError(t, os.WriteFile(metaMaskPassword, []byte("metamask password\n"), 0o600))
	fullResults := filepath.Join(work, "full")
	partialResults := filepath.Join(work, "partial")
	screens := recorder{t: t, paths: map[string]string{
		userDataDir: "<user-data-dir>", bundlePath: "<bundle>", bothPasswords: "<both-passwords>",
		metaMaskPassword: "<metamask-password>", fullResults: "<full-results>", partialResults: "<partial-results>",
	}}

	require.Equal(t, 0, screens.run("archive", "-b", "chrome", "-p", userDataDir, "-o", bundlePath))
	screens.file("bundle", bundlePath)
	require.Equal(t, 0, screens.run("inspect", bundlePath))
	require.Equal(t, 0, screens.run("inspect", bundlePath, "--json"))
	require.Equal(t, 0, screens.run("restore", bundlePath, "--password-file", bothPasswords, "-d", fullResults))
	screens.file("full results: mnemonic.json", filepath.Join(fullResults, "mnemonic.json"))
	require.Equal(t, 3, screens.run("restore", bundlePath, "--password-file", metaMaskPassword, "-f", "csv", "-d", partialResults))
	screens.file("partial results: mnemonic.csv", filepath.Join(partialResults, "mnemonic.csv"))

	golden.Assert(t, "archive-inspect-restore.golden", screens.screens.String())
}

// A record of a wallet this build does not know still inspects, beside the ones it does.
func TestInspectPartialGolden(t *testing.T) {
	var records []bundle.Record
	for _, walletName := range []string{metamask.Name, "netscape-wallet"} {
		record, err := bundle.NewRecord(bundle.Record{
			Wallet: walletName, Browser: "chrome", Profile: "Default", Format: walletName + "-v1",
			RawVault: makeTestVault(t, "password", 10000),
		})
		require.NoError(t, err)
		records = append(records, record)
	}
	bundlePath := filepath.Join(t.TempDir(), "mixed.hwd")
	require.NoError(t, bundle.Write(bundlePath, bundle.New("test", records, nil)))
	screens := recorder{t: t, paths: map[string]string{bundlePath: "<bundle>"}}

	require.Equal(t, 3, screens.run("inspect", bundlePath))
	require.Equal(t, 3, screens.run("inspect", bundlePath, "--json"))

	golden.Assert(t, "inspect-partial.golden", screens.screens.String())
}
