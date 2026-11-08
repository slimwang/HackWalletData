package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

func testRecord(raw []byte) vault.Record {
	return vault.Record{Wallet: "test-wallet", Browser: "chrome", Profile: "Default", Format: "test-format", RawVault: raw}
}

func TestWriteReadAndRejectOverwrite(t *testing.T) {
	record, err := vault.NewRecord(testRecord([]byte(`{
  "data": "abc",
  "unknown": {"kept": true}
}`)))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "Vaults.hwd")
	value := New("test", []vault.Record{record}, nil)
	require.NoError(t, Write(path, value))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assertOwnerOnly(t, info)

	loaded, err := Read(path)
	require.NoError(t, err)
	require.Len(t, loaded.Vaults, 1)
	assert.Equal(t, record.ID, loaded.Vaults[0].ID)

	assert.Error(t, Write(path, value), "expected overwrite to be rejected")
}

func TestReadRejectsTamperedRawVault(t *testing.T) {
	record, err := vault.NewRecord(testRecord([]byte(`{"data":"abc"}`)))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "Vaults.hwd")
	require.NoError(t, Write(path, New("test", []vault.Record{record}, nil)))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	tampered := strings.Replace(string(data), `"abc"`, `"abd"`, 1)
	require.NoError(t, os.WriteFile(path, []byte(tampered), 0o600))

	_, err = Read(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match its contents")
}

func TestWriteKeepsTheSummary(t *testing.T) {
	record, err := vault.NewRecord(testRecord([]byte(`{"data":"abc"}`)))
	require.NoError(t, err)
	summary := []SummaryRow{
		{Browser: "chrome", Profile: "Default", Wallet: "test-wallet", Outcome: "ok", Vaults: 1},
		{Browser: "chrome", Profile: "Default", Wallet: "other", Outcome: "error", Detail: "copy storage: permission denied"},
	}
	path := filepath.Join(t.TempDir(), "case.hwd")
	require.NoError(t, Write(path, New("test", []vault.Record{record}, summary)))

	loaded, err := Read(path)

	require.NoError(t, err)
	assert.Equal(t, SchemaVersion, loaded.SchemaVersion)
	assert.Equal(t, summary, loaded.Summary)
}

// encoding/json escapes these for HTML by default, which once made a written bundle fail its own read.
func TestWriteKeepsCharactersJSONWouldEscapeForHTML(t *testing.T) {
	raw := `{"store":"https://dapp.example/?a=1&b=<2>"}`
	record, err := vault.NewRecord(testRecord([]byte(raw)))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "case.hwd")
	require.NoError(t, Write(path, New("test", []vault.Record{record}, nil)))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	loaded, err := Read(path)

	require.NoError(t, err)
	assert.Contains(t, string(data), "a=1&b=<2>")
	assert.JSONEq(t, raw, string(loaded.Vaults[0].RawVault))
}

func TestReadRejectsDuplicateMemberNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "case.hwd")
	require.NoError(t, os.WriteFile(path, []byte(`{"schema_version":1,"schema_version":2,"vaults":[]}`), 0o600))

	_, err := Read(path)

	require.ErrorContains(t, err, `duplicate object member name "schema_version"`)
}

func TestReadRejectsAnyOtherSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "other.hwd")
	require.NoError(t, os.WriteFile(path, []byte(`{"schema_version":2,"vaults":[]}`), 0o600))

	_, err := Read(path)

	require.ErrorContains(t, err, "unsupported .hwd schema version 2")
}
