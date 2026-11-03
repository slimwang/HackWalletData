//go:build darwin

package browser

import (
	"os"
	"path/filepath"
)

func (b Browser) Platform() Platform { return b.Darwin }

func userDataRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support"), nil
}
