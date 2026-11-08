// Package output renders what the commands print and the result file restore writes. Nothing it renders carries a
// password.
package output

import (
	"encoding/csv"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/privatefile"
)

// WriteSummary prints the archive summary as a table, one row per browser, profile, and wallet.
func WriteSummary(w io.Writer, rows []bundle.SummaryRow) error {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Browser\tProfile\tWallet\tResult\tVaults\tDetail")
	for _, row := range rows {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%d\t%s\n",
			row.Browser, orDash(row.Profile), orDash(row.Wallet), row.Outcome, row.Vaults, detail(row))
	}
	return table.Flush()
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func detail(row bundle.SummaryRow) string {
	switch {
	case row.Detail != "":
		return row.Detail
	case len(row.Skipped) > 0:
		return fmt.Sprintf("%d record(s) skipped: %s", len(row.Skipped), row.Skipped[0])
	default:
		return ""
	}
}

// WriteJSON writes v indented, deterministic, and newline-terminated, as inspect prints and restore saves.
func WriteJSON(w io.Writer, v any) error {
	data, err := marshalJSON(v)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func marshalJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Format is the file format restore writes its results in.
type Format int

const (
	JSON Format = iota + 1
	CSV
)

func (f Format) String() string {
	switch f {
	case JSON:
		return "json"
	case CSV:
		return "csv"
	default:
		return "unset"
	}
}

// ParseFormat reads a -f value; empty means JSON.
func ParseFormat(name string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "json":
		return JSON, nil
	case "csv":
		return CSV, nil
	default:
		return 0, fmt.Errorf("unknown format %q, available: json|csv", name)
	}
}

// Recovered is one recovered mnemonic as the result file records it.
type Recovered struct {
	VaultID  string `json:"vault_id"`
	Wallet   string `json:"wallet"`
	Browser  string `json:"browser"`
	Profile  string `json:"profile"`
	Mnemonic string `json:"mnemonic"`
}

// WriteMnemonics writes rows to mnemonic.json or mnemonic.csv in dir, which it creates owner-only. Every row is a
// wallet secret, so the file is private and never replaces an existing one.
func WriteMnemonics(dir string, format Format, rows []Recovered) error {
	var (
		data []byte
		err  error
	)
	switch format {
	case JSON:
		data, err = marshalJSON(rows)
	case CSV:
		data, err = encodeCSV(rows)
	default:
		return fmt.Errorf("unsupported result format %v", format)
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return privatefile.Write(filepath.Join(dir, "mnemonic."+format.String()), data)
}

func encodeCSV(rows []Recovered) ([]byte, error) {
	records := [][]string{{"vault_id", "wallet", "browser", "profile", "mnemonic"}}
	for _, row := range rows {
		records = append(records, []string{row.VaultID, row.Wallet, row.Browser, row.Profile, row.Mnemonic})
	}
	var buffer strings.Builder
	writer := csv.NewWriter(&buffer)
	if err := writer.WriteAll(records); err != nil {
		return nil, err
	}
	return []byte(buffer.String()), nil
}
