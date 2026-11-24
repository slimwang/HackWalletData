// Package browser holds the browser table and the types the base packages hand the pipeline.
package browser

import (
	"errors"
	"path/filepath"
	"slices"
)

// Browser is one browser HWD knows. Name is the -b value and every vault's browser; DisplayName goes in the log.
type Browser struct {
	Name        string
	DisplayName string
	Base        Base

	Darwin  Platform
	Linux   Platform
	Windows Platform
}

// Base is what a browser is built on; it selects the base package.
type Base int

const (
	Chromium Base = iota + 1
)

// Platform is one OS's half of a Browser; one without a UserDataDirRelativePath means the browser is not supported there.
type Platform struct {
	UserDataDirRelativePath string // slash-separated, relative to the OS's user data root (see userDataRoot)
}

// Supported returns the browsers of the running OS, in table order.
func Supported() []Browser {
	var out []Browser
	for _, browser := range browsers {
		if browser.Platform().UserDataDirRelativePath != "" {
			out = append(out, browser)
		}
	}
	return out
}

// Names are this OS's browser names, sorted for the -b help.
func Names() []string {
	supported := Supported()
	names := make([]string, len(supported))
	for i, browser := range supported {
		names[i] = browser.Name
	}
	slices.Sort(names)
	return names
}

// Lookup finds one of this OS's browsers by name.
func Lookup(name string) (Browser, bool) {
	for _, browser := range Supported() {
		if browser.Name == name {
			return browser, true
		}
	}
	return Browser{}, false
}

// DefaultUserDataDirPath is where the browser keeps its profiles on this OS when -p does not say otherwise.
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
