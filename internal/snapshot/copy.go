package snapshot

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/slimwang/hackwalletdata/internal/log"
)

// errSourceChanged reports that the browser wrote to the LevelDB directory while
// it was being copied. It is transient by nature, so the copy is retried.
var errSourceChanged = errors.New("source changed during copy")

const (
	copyAttempts   = 4
	copyRetryDelay = 100 * time.Millisecond
)

type fileState struct {
	Size    int64
	ModTime time.Time
}

// copyDir copies a LevelDB directory that the browser may be writing to, retrying
// while the source keeps changing underneath it. LOCK is never copied.
func copyDir(source, destination string) error {
	return retryWhileSourceChanges(func(attempt int) error {
		if attempt > 0 {
			log.Debugf("%s changed while it was copied; copying again (attempt %d of %d)", source, attempt+1, copyAttempts)
			if err := os.RemoveAll(destination); err != nil {
				return err
			}
		}
		return copyDirOnce(source, destination)
	})
}

// retryWhileSourceChanges reruns attempt while it reports errSourceChanged.
// Any other error is final, and so is the last attempt.
func retryWhileSourceChanges(attempt func(int) error) error {
	var err error
	for i := range copyAttempts {
		if i > 0 {
			time.Sleep(copyRetryDelay)
		}
		if err = attempt(i); err == nil || !errors.Is(err, errSourceChanged) {
			return err
		}
	}
	return err
}

func copyDirOnce(source, destination string) error {
	before, err := readFileStates(source)
	if err != nil {
		return err
	}
	if len(before) == 0 {
		return errors.New("no LevelDB files found")
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return err
	}
	for name := range before {
		if err := copyFile(filepath.Join(source, name), filepath.Join(destination, name)); err != nil {
			return err
		}
	}
	after, err := readFileStates(source)
	if err != nil {
		return err
	}
	if len(before) != len(after) {
		return fmt.Errorf("%w: file set", errSourceChanged)
	}
	for name, first := range before {
		second, ok := after[name]
		if !ok || first.Size != second.Size || !first.ModTime.Equal(second.ModTime) {
			return fmt.Errorf("%w: %s", errSourceChanged, name)
		}
	}
	return nil
}

func readFileStates(dir string) (map[string]fileState, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	result := make(map[string]fileState)
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "LOCK" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		result[entry.Name()] = fileState{Size: info.Size(), ModTime: info.ModTime()}
	}
	return result, nil
}

func copyFile(source, destination string) (err error) {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer sourceFile.Close()
	destinationFile, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := destinationFile.Close(); err == nil {
			err = closeErr
		}
	}()
	if _, err = io.Copy(destinationFile, sourceFile); err != nil {
		return err
	}
	return destinationFile.Sync()
}
