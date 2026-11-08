// Package privatefile writes the files that hold wallet material: created owner-only, never replacing an existing
// file, and never left half-written.
package privatefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Write writes data to a new file at path through a synced temporary file in the same directory, created 0600, and
// refuses to replace a file that exists before or appears during the write.
func Write(path string, data []byte) (err error) {
	if path == "" {
		return errors.New("output path is required")
	}
	if err := refuseExisting(path); err != nil {
		return err
	}

	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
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
	if err = refuseExisting(path); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func refuseExisting(path string) error {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return fmt.Errorf("output file already exists: %s", path)
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return err
	}
}
