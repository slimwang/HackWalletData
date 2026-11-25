// Package privatefile writes the files that hold wallet material: created owner-only, never replacing an existing
// file, and never left half-written.
package privatefile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Write writes data to a new file at path through a synced temporary file in the same directory, which os.CreateTemp
// makes 0600. It never replaces a file at path, including one that appears while it writes.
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

	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return publish(tempPath, path, os.Link)
}

// publish names the finished temporary file path. A hard link fails atomically when path exists, where a rename would
// replace it; a filesystem without hard links, such as FAT or exFAT, falls back to checking path right before renaming.
func publish(tempPath, path string, link func(oldname, newname string) error) error {
	err := link(tempPath, path)
	switch {
	case err == nil:
		_ = os.Remove(tempPath) // path is complete; a leftover temporary name would only repeat it
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("output file already exists: %s", path)
	}
	if err := refuseExisting(path); err != nil {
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
