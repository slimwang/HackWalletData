// Package bundle reads and writes the .hwd file that carries collected vaults from the origin host to the analyst
// host. It is this tool's own format, so it is decoded strictly: duplicate members and invalid UTF-8 are errors.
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

// SchemaVersion is the .hwd format version this build writes and the only one it reads.
const SchemaVersion = 1

// Bundle is the .hwd file archive writes on the origin host and inspect and restore read on the analyst host.
type Bundle struct {
	SchemaVersion int          `json:"schema_version"`
	ToolVersion   string       `json:"tool_version"`
	CreatedAt     time.Time    `json:"created_at"`
	Vaults        []Record     `json:"vaults"`
	Summary       []SummaryRow `json:"summary,omitempty"`
}

// SummaryRow is one line of the archive summary, kept so whoever restores the bundle sees what collection missed.
// Detail and Skipped are the text of the errors archive saw: a bundle carries messages, not Go errors.
type SummaryRow struct {
	Browser string   `json:"browser"`
	Profile string   `json:"profile,omitempty"`
	Wallet  string   `json:"wallet,omitempty"`
	Outcome string   `json:"outcome"`
	Vaults  int      `json:"vaults"`
	Detail  string   `json:"detail,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// New stamps a bundle of vaults and the archive summary with this build's schema and tool version.
func New(toolVersion string, vaults []Record, summary []SummaryRow) Bundle {
	return Bundle{
		SchemaVersion: SchemaVersion,
		ToolVersion:   toolVersion,
		CreatedAt:     time.Now().UTC(),
		Vaults:        vaults,
		Summary:       summary,
	}
}

// maxBytes bounds what Read loads, far above a real bundle's few kilobytes per vault, so a corrupt or hostile file
// fails before it fills memory.
const maxBytes = 64 << 20

// Read loads the bundle at path and validates it, every record included.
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

	// json/v2 rejects duplicate names and invalid UTF-8, so a tampered bundle cannot mean two things at once.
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

// Validate checks the schema version and that each record is unique and still matches its contents.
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

// Write validates bundle and writes it to a new private file at path, never replacing an existing one.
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
