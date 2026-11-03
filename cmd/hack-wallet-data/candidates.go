package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/slimwang/hackwalletdata/internal/recovery"
)

// readCandidates takes --password, else --password-file, else a terminal prompt, which keeps the password out of
// shell history and the process list. app.ValidateRestore has already refused both flags together.
func readCandidates(password, passwordFile string, stdin *os.File, stderr io.Writer) ([]string, error) {
	switch {
	case password != "":
		return []string{password}, nil
	case passwordFile != "":
		return recovery.ReadCandidateFile(passwordFile)
	}
	if !term.IsTerminal(int(stdin.Fd())) {
		return nil, errors.New("password is required; use --password or --password-file when stdin is not a terminal")
	}
	fmt.Fprint(stderr, "Password: ")
	value, err := term.ReadPassword(int(stdin.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return nil, err
	}
	defer clear(value)
	if len(value) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return []string{string(value)}, nil
}
