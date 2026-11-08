package output

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/bundle"
)

func TestWriteSummary(t *testing.T) {
	row := func(walletName, outcome string, vaults int) bundle.SummaryRow {
		return bundle.SummaryRow{Browser: "chrome", Profile: "Default", Wallet: walletName, Outcome: outcome, Vaults: vaults}
	}
	partial := row("trust", "partial", 1)
	partial.Skipped = []string{`StoredKey "x" is not valid JSON`, `StoredKey "y" is not valid JSON`}
	var buffer bytes.Buffer

	require.NoError(t, WriteSummary(&buffer, []bundle.SummaryRow{
		{Browser: "chrome", Outcome: "error", Detail: "permission denied"},
		row("metamask", "ok", 1),
		partial,
		row("phantom", "absent", 0),
	}))

	assert.Equal(t, ""+
		"Browser  Profile  Wallet    Result   Vaults  Detail\n"+
		"chrome   -        -         error    0       permission denied\n"+
		"chrome   Default  metamask  ok       1       \n"+
		"chrome   Default  trust     partial  1       2 record(s) skipped: StoredKey \"x\" is not valid JSON\n"+
		"chrome   Default  phantom   absent   0       \n", buffer.String())
}

// JSON v1 escaped these for HTML, which once made a written bundle differ from what its ID hashed.
func TestWriteJSONIsIndentedAndKeepsHTMLCharacters(t *testing.T) {
	var buffer bytes.Buffer

	require.NoError(t, WriteJSON(&buffer, map[string]string{"b": "<&>", "a": "x"}))

	written := buffer.String()
	assert.JSONEq(t, `{"a":"x","b":"<&>"}`, written)
	assert.Contains(t, written, "\n  \"a\": \"x\",\n  \"b\": \"<&>\"\n", "keys sorted, two-space indent, no HTML escaping")
	assert.True(t, strings.HasSuffix(written, "}\n"), "the output ends with a newline")
}

func TestParseFormat(t *testing.T) {
	for _, testCase := range []struct {
		name string
		want Format
	}{{"", JSON}, {"json", JSON}, {" CSV ", CSV}} {
		got, err := ParseFormat(testCase.name)
		require.NoErrorf(t, err, "%q", testCase.name)
		assert.Equalf(t, testCase.want, got, "%q", testCase.name)
	}
	_, err := ParseFormat("xml")
	require.ErrorContains(t, err, `unknown format "xml"`)
}

var recovered = []Recovered{{VaultID: "vault-1", Wallet: "metamask", Browser: "chrome", Profile: "Default", Mnemonic: "phrase"}}

func TestWriteMnemonicsAsJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")

	require.NoError(t, WriteMnemonics(dir, JSON, recovered))

	data, err := os.ReadFile(filepath.Join(dir, "mnemonic.json"))
	require.NoError(t, err)
	assert.JSONEq(t, `[{"vault_id":"vault-1","wallet":"metamask","browser":"chrome","profile":"Default","mnemonic":"phrase"}]`, string(data))
	if runtime.GOOS != "windows" { // Windows has no Unix mode bits
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm())
	}
}

func TestWriteMnemonicsAsCSV(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, WriteMnemonics(dir, CSV, recovered))

	data, err := os.ReadFile(filepath.Join(dir, "mnemonic.csv"))
	require.NoError(t, err)
	assert.Equal(t, "vault_id,wallet,browser,profile,mnemonic\nvault-1,metamask,chrome,Default,phrase\n", string(data))
}

func TestWriteMnemonicsNeverReplacesAResult(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, WriteMnemonics(dir, JSON, recovered))

	require.ErrorContains(t, WriteMnemonics(dir, JSON, recovered), "already exists")
}
