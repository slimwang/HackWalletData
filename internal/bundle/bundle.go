package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

const SchemaVersion = 1

type Bundle struct {
	SchemaVersion int                  `json:"schema_version"`
	ToolVersion   string               `json:"tool_version"`
	CreatedAt     time.Time            `json:"created_at"`
	Vaults        []wallet.VaultRecord `json:"vaults"`
	Warnings      []wallet.Warning     `json:"warnings,omitempty"`
}

func New(toolVersion string, vaults []wallet.VaultRecord, warnings []wallet.Warning) Bundle {
	return Bundle{
		SchemaVersion: SchemaVersion,
		ToolVersion:   toolVersion,
		CreatedAt:     time.Now().UTC(),
		Vaults:        vaults,
		Warnings:      warnings,
	}
}

func Read(path string) (Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, err
	}

	var result Bundle
	if err := json.Unmarshal(data, &result); err != nil {
		return Bundle{}, fmt.Errorf("invalid .hwd JSON: %w", err)
	}
	if err := result.Validate(); err != nil {
		return Bundle{}, err
	}
	return result, nil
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

func Write(path string, value Bundle) error {
	if err := value.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteFile(path, data)
}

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
