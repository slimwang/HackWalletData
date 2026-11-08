// Package snapshot holds point-in-time copies of one user data dir's wallet storage, which extractors read instead
// of the live profile.
package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Dir is a private temporary directory holding copies of storage directories from one user data dir, each under
// its path relative to that dir.
type Dir struct {
	path   string
	failed map[string]error // keyed by the cleaned relative path, so any spelling of a path finds its failure
}

// Capture copies each slash-separated path relative to root into a new private temporary directory, which Close
// removes. A path that fails keeps its error for Path instead of stopping the rest. Only ctx stops the capture,
// which then removes what it copied.
func Capture(ctx context.Context, root string, paths []string) (*Dir, error) {
	tempDir, err := os.MkdirTemp("", "hwd-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	d := &Dir{path: tempDir, failed: make(map[string]error)}
	captured := make(map[string]bool, len(paths))
	for _, relativePath := range paths {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(fmt.Errorf("capture: %w", err), d.Close())
		}
		local, err := localPath(relativePath)
		if err != nil || captured[local] {
			continue // Path reports the error of a path outside the snapshot
		}
		captured[local] = true
		if err := d.capture(root, local); err != nil {
			d.failed[local] = err
		}
	}
	return d, nil
}

// capture leaves no partial copy behind, so a failed directory is never read as a smaller database.
func (d *Dir) capture(root, local string) error {
	target := filepath.Join(d.path, local)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(target), err)
	}
	if err := copyDir(filepath.Join(root, local), target); err != nil {
		_ = os.RemoveAll(target)
		return err
	}
	return nil
}

// Path returns the copy of relativePath. It reports fs.ErrNotExist for a path never captured or gone before
// Capture reached it, and otherwise the error its copy failed with.
func (d *Dir) Path(relativePath string) (string, error) {
	local, err := localPath(relativePath)
	if err != nil {
		return "", err
	}
	if err, ok := d.failed[local]; ok {
		return "", err
	}
	copied := filepath.Join(d.path, local)
	if _, err := os.Lstat(copied); err != nil {
		return "", err
	}
	return copied, nil
}

// Close removes every copy.
func (d *Dir) Close() error {
	if err := os.RemoveAll(d.path); err != nil {
		return fmt.Errorf("remove snapshot dir %s: %w", d.path, err)
	}
	return nil
}

// localPath keeps relativePath inside the snapshot.
func localPath(relativePath string) (string, error) {
	nativePath := filepath.FromSlash(relativePath)
	if !filepath.IsLocal(nativePath) {
		return "", fmt.Errorf("%q is outside the snapshot directory", relativePath)
	}
	return filepath.Clean(nativePath), nil
}
