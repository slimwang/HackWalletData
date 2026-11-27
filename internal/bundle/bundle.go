package bundle

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/slimwang/hackwalletdata/internal/privatefile"
)

const SchemaVersion = 1

type Bundle struct {
	SchemaVersion int          `json:"schema_version"`
	ToolVersion   string       `json:"tool_version"`
	CreatedAt     time.Time    `json:"created_at"`
	Vaults        []Record     `json:"vaults"`
	Summary       []SummaryRow `json:"summary,omitempty"`
}

type SummaryRow struct {
	Browser string   `json:"browser"`
	Profile string   `json:"profile,omitempty"`
	Wallet  string   `json:"wallet,omitempty"`
	Outcome string   `json:"outcome"`
	Vaults  int      `json:"vaults"`
	Detail  string   `json:"detail,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

func New(toolVersion string, vaults []Record, summary []SummaryRow) Bundle {
	return Bundle{
		SchemaVersion: SchemaVersion,
		ToolVersion:   toolVersion,
		CreatedAt:     time.Now().UTC(),
		Vaults:        vaults,
		Summary:       summary,
	}
}

const maxBytes = 64 << 20

func Read(path string) (Bundle, error) {
	file, err := os.Open(path)
	if err != nil {
		return Bundle{}, err
	}
	defer file.Close()
	data, err := readAtMost(file, maxBytes)
	if err != nil {
		return Bundle{}, fmt.Errorf("%s: %w", path, err)
	}

	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return Bundle{}, fmt.Errorf("invalid .hwd JSON: %w", err)
	}
	if err := bundle.Validate(); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}

func readAtMost(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes, which no .hwd bundle is", limit)
	}
	return data, nil
}

func (b Bundle) Validate() error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported .hwd schema version %d", b.SchemaVersion)
	}
	if len(b.Vaults) == 0 {
		return errors.New(".hwd contains no vault records")
	}
	seen := make(map[string]struct{}, len(b.Vaults))
	for _, record := range b.Vaults {
		if _, exists := seen[record.ID]; exists {
			return fmt.Errorf("duplicate vault ID %s", record.ID)
		}
		seen[record.ID] = struct{}{}
		if err := record.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func Write(path string, bundle Bundle) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(bundle, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return err
	}
	return privatefile.Write(path, append(data, '\n'))
}
