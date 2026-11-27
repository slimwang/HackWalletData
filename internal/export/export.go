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

type Mnemonic struct {
	VaultID  string `json:"vault_id"`
	Wallet   string `json:"wallet"`
	Browser  string `json:"browser"`
	Profile  string `json:"profile"`
	Mnemonic string `json:"mnemonic"`
}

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
