//go:build linux

package browser

import (
	"os"
	"path/filepath"
)

func (b Browser) Platform() Platform { return b.Linux }

func userDataRoot() (string, error) {
	if configDir := os.Getenv("XDG_CONFIG_HOME"); configDir != "" {
		return configDir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config"), nil
}
