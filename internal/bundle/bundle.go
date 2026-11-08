// Package bundle reads and writes the .hwd file that carries collected vaults from the origin host to the analyst
// host. It is this tool's own format, so it is decoded strictly: duplicate members and invalid UTF-8 are errors.
package bundle

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// SchemaVersion is the .hwd format version this build writes and the only one it reads.
const SchemaVersion = 1

// Bundle is the .hwd file archive writes on the origin host and inspect and restore read on the analyst host.
type Bundle struct {
	SchemaVersion int            `json:"schema_version"`
	ToolVersion   string         `json:"tool_version"`
	CreatedAt     time.Time      `json:"created_at"`
	Vaults        []vault.Record `json:"vaults"`
	Summary       []SummaryRow   `json:"summary,omitempty"`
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
func New(toolVersion string, vaults []vault.Record, summary []SummaryRow) Bundle {
	return Bundle{
		SchemaVersion: SchemaVersion,
		ToolVersion:   toolVersion,
		CreatedAt:     time.Now().UTC(),
		Vaults:        vaults,
		Summary:       summary,
	}
}

// Read loads the bundle at path and validates it, every record included.
func Read(path string) (Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, err
	}

	// json/v2 rejects duplicate names and invalid UTF-8, so a tampered bundle cannot mean two things at once.
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return Bundle{}, fmt.Errorf("invalid .hwd JSON: %w", err)
	}
	if err := b.Validate(); err != nil {
		return Bundle{}, err
	}
	return b, nil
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

// Write validates b and writes it to a new private file at path, never replacing an existing one.
func Write(path string, b Bundle) error {
	if err := b.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(b, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return err
	}
	return WriteFile(path, append(data, '\n'))
}

// WriteFile writes data to a new file at path, created 0600 through a synced same-directory temporary file and
// never replacing an existing one.
func WriteFile(path string, data []byte) (err error) {
	if path == "" {
		return errors.New("output path is required")
	}
	if _, statErr := os.Stat(path); statErr == nil {
		return fmt.Errorf("output file already exists: %s", path)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}

	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer func() {
		_ = file.Close()
		if err != nil {
			_ = os.Remove(tempPath)
		}
	}()

	if err = file.Chmod(0o600); err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}

	if _, statErr := os.Stat(path); statErr == nil {
		return fmt.Errorf("output file appeared while writing: %s", path)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err = os.Rename(tempPath, path); err != nil {
		return err
	}
	return nil
}
