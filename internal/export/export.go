// Package export writes what the commands hand over as data: the JSON inspect prints and the result file restore
// writes. Nothing it writes carries a password.
package export

import (
	"encoding/csv"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/privatefile"
)

// WriteJSON writes value indented, deterministic, and newline-terminated, as inspect prints and restore saves.
func WriteJSON(out io.Writer, value any) error {
	data, err := marshalJSON(value)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

func marshalJSON(value any) ([]byte, error) {
	data, err := json.Marshal(value, jsontext.WithIndent("  "), json.Deterministic(true))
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

// Mnemonic is one recovered mnemonic as the result file records it.
type Mnemonic struct {
	VaultID  string `json:"vault_id"`
	Wallet   string `json:"wallet"`
	Browser  string `json:"browser"`
	Profile  string `json:"profile"`
	Mnemonic string `json:"mnemonic"`
}

// WriteMnemonics writes rows to mnemonic.json or mnemonic.csv in dir, which it creates owner-only. Every row is a
// wallet secret, so the file is private and never replaces an existing one.
func WriteMnemonics(dir string, format Format, rows []Mnemonic) error {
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
	return privatefile.Write(MnemonicPath(dir, format), data)
}

// MnemonicPath is the file WriteMnemonics writes in dir for format.
func MnemonicPath(dir string, format Format) string {
	return filepath.Join(dir, "mnemonic."+format.String())
}

func encodeCSV(rows []Mnemonic) ([]byte, error) {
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
