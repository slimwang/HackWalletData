package recovery

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

func ReadCandidates(password, passwordFile string, stdin *os.File, stderr io.Writer) ([]string, error) {
	if password != "" && passwordFile != "" {
		return nil, errors.New("--password and --password-file are mutually exclusive")
	}
	if password != "" {
		return []string{password}, nil
	}
	if passwordFile != "" {
		file, err := os.Open(passwordFile)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		var candidates []string
		for scanner.Scan() {
			candidate := scanner.Text()
			if candidate != "" {
				candidates = append(candidates, candidate)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		if len(candidates) == 0 {
			return nil, errors.New("password file contains no candidates")
		}
		return candidates, nil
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
	if len(value) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return []string{string(value)}, nil
}
