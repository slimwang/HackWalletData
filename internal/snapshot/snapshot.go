// Package snapshot holds the point-in-time copies of wallet storage that extractors read instead of a live profile.
package snapshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// File is one LevelDB directory to capture.
type File struct {
	UserDataDirID   string // the user data dir's ID; also the snapshot it lands in
	UserDataDirPath string // absolute path of the user data dir it is copied from
	RelativePath    string // slash-separated path relative to UserDataDirPath, and to the snapshot
}

// Dir is a snapshot directory, laid out as <dir>/<UserDataDirID>/<RelativePath>: one Snapshot per user data dir.
type Dir struct {
	path   string
	failed map[string]error // keyed by the cleaned <UserDataDirID>/<RelativePath>, so any spelling of a file finds its failure
}

// Temp creates a private temporary snapshot directory, which Close removes.
func Temp() (*Dir, error) {
	path, err := os.MkdirTemp("", "hwd-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	return &Dir{path: path, failed: make(map[string]error)}, nil
}

// Capture keeps a file's own failure for Snapshot.Path instead of stopping the rest of the capture.
func (d *Dir) Capture(ctx context.Context, files []File) error {
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("capture: %w", err)
		}
		local, err := localPath(file.UserDataDirID, file.RelativePath)
		if err != nil {
			continue // Snapshot.Path reports the same error for this file
		}
		if err := d.capture(local, file); err != nil {
			d.failed[local] = err
		} else {
			delete(d.failed, local)
		}
	}
	return nil
}

// capture leaves no partial copy behind, so a failed directory is never read as a smaller database.
func (d *Dir) capture(local string, file File) error {
	target := filepath.Join(d.path, local)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(target), err)
	}
	if err := Copy(filepath.Join(file.UserDataDirPath, filepath.FromSlash(file.RelativePath)), target); err != nil {
		_ = os.RemoveAll(target)
		return err
	}
	return nil
}

func (d *Dir) Snapshot(userDataDirID string) Snapshot {
	return Snapshot{userDataDirID: userDataDirID, root: d.path, failed: d.failed}
}

func (d *Dir) Close() error {
	if err := os.RemoveAll(d.path); err != nil {
		return fmt.Errorf("remove snapshot dir %s: %w", d.path, err)
	}
	return nil
}

// Snapshot is one user data dir's captured files.
type Snapshot struct {
	userDataDirID string
	root          string
	failed        map[string]error
}

// Path reports fs.ErrNotExist for a file never captured or gone before Capture reached it, else the copy's error.
func (s Snapshot) Path(relativePath string) (string, error) {
	local, err := localPath(s.userDataDirID, relativePath)
	if err != nil {
		return "", err
	}
	if err, ok := s.failed[local]; ok {
		return "", err
	}
	fullPath := filepath.Join(s.root, local)
	if _, err := os.Lstat(fullPath); err != nil {
		return "", err
	}
	return fullPath, nil
}

// localPath keeps relativePath inside its own user data dir's snapshot, not merely inside the snapshot directory.
func localPath(userDataDirID, relativePath string) (string, error) {
	nativePath := filepath.FromSlash(relativePath)
	if !filepath.IsLocal(userDataDirID) || userDataDirID == "." || strings.ContainsAny(userDataDirID, `/\`) ||
		!filepath.IsLocal(nativePath) {
		return "", fmt.Errorf("%q in %q is outside the snapshot directory", relativePath, userDataDirID)
	}
	return filepath.Join(userDataDirID, nativePath), nil
}
