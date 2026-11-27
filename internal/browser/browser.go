package browser

import (
	"errors"
	"path/filepath"
	"slices"
)

type Browser struct {
	Name        string
	DisplayName string
	Base        Base

	Darwin  Platform
	Linux   Platform
	Windows Platform
}

type Base int

const (
	Chromium Base = iota + 1
)

type Platform struct {
	UserDataDirRelativePath string
}

func Supported() []Browser {
	var out []Browser
	for _, browser := range browsers {
		if browser.Platform().UserDataDirRelativePath != "" {
			out = append(out, browser)
		}
	}
	return out
}

func Names() []string {
	supported := Supported()
	names := make([]string, len(supported))
	for i, browser := range supported {
		names[i] = browser.Name
	}
	slices.Sort(names)
	return names
}

func Lookup(name string) (Browser, bool) {
	for _, browser := range Supported() {
		if browser.Name == name {
			return browser, true
		}
	}
	return Browser{}, false
}

func (b Browser) DefaultUserDataDirPath() (string, error) {
	relativePath := b.Platform().UserDataDirRelativePath
	if relativePath == "" {
		return "", errors.New(b.Name + " is not supported on this OS")
	}
	root, err := userDataRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, filepath.FromSlash(relativePath)), nil
}
