package privatefile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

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

func publish(tempPath, path string, link func(oldname, newname string) error) error {
	err := link(tempPath, path)
	switch {
	case err == nil:
		_ = os.Remove(tempPath)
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
