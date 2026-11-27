package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type Snapshot struct {
	path   string
	failed map[string]error
}

func Capture(ctx context.Context, userDataDirPath string, relativePaths []string) (*Snapshot, error) {
	tempDir, err := os.MkdirTemp("", "hwd-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	snapshot := &Snapshot{path: tempDir, failed: make(map[string]error)}
	captured := make(map[string]bool, len(relativePaths))
	for _, relativePath := range relativePaths {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(fmt.Errorf("capture: %w", err), snapshot.Close())
		}
		local, err := localPath(relativePath)
		if err != nil || captured[local] {
			continue
		}
		captured[local] = true
		if err := snapshot.capture(userDataDirPath, local); err != nil {
			snapshot.failed[local] = err
		}
	}
	return snapshot, nil
}

func (s *Snapshot) capture(userDataDirPath, local string) error {
	target := filepath.Join(s.path, local)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(target), err)
	}
	if err := copyDir(filepath.Join(userDataDirPath, local), target); err != nil {
		_ = os.RemoveAll(target)
		return err
	}
	return nil
}

func (s *Snapshot) Path(relativePath string) (string, error) {
	local, err := localPath(relativePath)
	if err != nil {
		return "", err
	}
	if err, ok := s.failed[local]; ok {
		return "", err
	}
	copied := filepath.Join(s.path, local)
	if _, err := os.Lstat(copied); err != nil {
		return "", err
	}
	return copied, nil
}

func (s *Snapshot) Close() error {
	if err := os.RemoveAll(s.path); err != nil {
		return fmt.Errorf("remove snapshot dir %s: %w", s.path, err)
	}
	return nil
}

func localPath(relativePath string) (string, error) {
	nativePath := filepath.FromSlash(relativePath)
	if !filepath.IsLocal(nativePath) {
		return "", fmt.Errorf("%q is outside the snapshot directory", relativePath)
	}
	return filepath.Clean(nativePath), nil
}
