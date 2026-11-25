package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/wallettest"
)

const testMnemonic = wallettest.Mnemonic

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, nil, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestHelpVersionAndUsageExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantText string
	}{
		{"help", []string{"--help"}, 0, "hack-wallet-data"},
		{"version", []string{"version"}, 0, "hack-wallet-data"},
		{"unknown command", []string{"frobnicate"}, 2, "unknown command"},
		{"inspect missing arg", []string{"inspect"}, 2, "needs exactly one"},
		{"unknown flag", []string{"archive", "--nope"}, 2, "unknown flag"},
		{"profile-path with all", []string{"archive", "-p", "/tmp"}, 2, "single -b"},
		{"unknown wallet", []string{"restore", "x.hwd", "-w", "nope", "--password", "p"}, 2, "unknown wallet"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, test.args...)
			require.Equalf(t, test.wantCode, code, "stderr: %s", stderr)
			assert.Contains(t, stdout+stderr, test.wantText)
		})
	}
}

// Every test runs through run, so a verbose run must not leave debug lines on for the next one.
func TestVerboseLastsOneRun(t *testing.T) {
	code, _, stderr := runCLI(t, "-v", "version")
	require.Equal(t, 0, code)
	assert.Regexp(t, `\[DBG\] root\.go:\d+: hack-wallet-data `, stderr)

	code, _, stderr = runCLI(t, "version")
	require.Equal(t, 0, code)
	assert.NotContains(t, stderr, "[DBG]")
}

func TestNoSubcommandPrintsHelp(t *testing.T) {
	code, stdout, stderr := runCLI(t)
	require.Equal(t, 0, code)
	assert.Contains(t, stdout+stderr, "Available Commands")
}

func TestInspectAndRestore(t *testing.T) {
	path := writeTestBundle(t, "correct password", 12000)

	code, stdout, stderr := runCLI(t, "inspect", path)
	require.Equalf(t, 0, code, "stderr: %s", stderr)
	assert.Contains(t, stdout, "12000 iterations", "the table shows each key derivation's cost")

	dir := filepath.Join(t.TempDir(), "out")
	code, _, stderr = runCLI(t, "restore", path, "--password", "correct password", "-d", dir)
	require.Equalf(t, 0, code, "stderr: %s", stderr)

	result, err := os.ReadFile(filepath.Join(dir, "mnemonic.json"))
	require.NoError(t, err)
	assert.Contains(t, string(result), testMnemonic)
	assert.NotContains(t, string(result), "correct password", "result leaked the matched password")
}

// archive reads a copy of the extension's LevelDB, so the bundle restores exactly what the profile held.
func TestArchiveThenRestore(t *testing.T) {
	userDataDir := t.TempDir()
	storage := filepath.Join(userDataDir, "Default", "Local Extension Settings", metamask.ExtensionID)
	require.NoError(t, os.MkdirAll(storage, 0o700))
	db, err := leveldb.OpenFile(storage, nil)
	require.NoError(t, err)
	controller, err := json.Marshal(map[string]string{"vault": string(makeTestVault(t, "correct password", 10000))})
	require.NoError(t, err)
	require.NoError(t, db.Put([]byte("KeyringController"), controller, nil))
	require.NoError(t, db.Close())
	path := filepath.Join(t.TempDir(), "case.hwd")

	code, _, stderr := runCLI(t, "archive", "-b", "chrome", "-p", userDataDir, "-o", path)
	require.Equalf(t, 0, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "Browser  Profile  Wallet")
	assert.Regexp(t, `chrome\s+Default\s+metamask\s+ok\s+1`, stderr)

	dir := filepath.Join(t.TempDir(), "out")
	code, _, stderr = runCLI(t, "restore", path, "--password", "correct password", "-d", dir)
	require.Equalf(t, 0, code, "stderr: %s", stderr)
	result, err := os.ReadFile(filepath.Join(dir, "mnemonic.json"))
	require.NoError(t, err)
	assert.Contains(t, string(result), testMnemonic)
}

func TestArchiveWithoutWalletStorageExitsOne(t *testing.T) {
	userDataDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(userDataDir, "Default"), 0o700))
	path := filepath.Join(t.TempDir(), "case.hwd")

	code, _, stderr := runCLI(t, "archive", "-b", "chrome", "-p", userDataDir, "-o", path)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr, "no wallet extension storage found")
	_, err := os.Stat(path)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestRestoreWrongPasswordExitsOne(t *testing.T) {
	path := writeTestBundle(t, "correct password", 12000)
	dir := filepath.Join(t.TempDir(), "out")
	code, _, _ := runCLI(t, "restore", path, "--password", "wrong password", "-d", dir)
	require.Equal(t, 1, code)
	_, err := os.Stat(filepath.Join(dir, "mnemonic.json"))
	assert.ErrorIs(t, err, fs.ErrNotExist, "a result file was written for a failed recovery")
}

func writeTestBundle(t *testing.T, password string, iterations int) string {
	t.Helper()
	record, err := bundle.NewRecord(bundle.Record{
		Wallet: metamask.Name, Browser: "chrome", Profile: "Default", Format: metamask.Format,
		RawVault: makeTestVault(t, password, iterations),
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "wallet-data.hwd")
	require.NoError(t, bundle.Write(path, bundle.New("test", []bundle.Record{record}, nil)))
	return path
}

func makeTestVault(t *testing.T, password string, iterations int) json.RawMessage {
	t.Helper()
	return wallettest.KeyringVault(t, password, wallettest.Keyrings(t, "HD Key Tree", testMnemonic), iterations)
}
