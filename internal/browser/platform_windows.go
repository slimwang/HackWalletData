//go:build windows

package browser

import (
	"errors"
	"os"
)

func (b Browser) Platform() Platform { return b.Windows }

func userDataRoot() (string, error) {
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		return localAppData, nil
	}
	return "", errors.New("LOCALAPPDATA is not set")
}
