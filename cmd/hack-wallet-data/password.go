package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/recovery"
)

// passwordFlags say where restore's password candidates come from: one on the command line, or a file of them.
type passwordFlags struct {
	password     string
	passwordFile string
}

func addPasswordFlags(command *cobra.Command, flags *passwordFlags) {
	command.Flags().StringVar(&flags.password, "password", "", "one password candidate (lands in shell history; prefer --password-file)")
	command.Flags().StringVar(&flags.passwordFile, "password-file", "", "file of password candidates, one per line")
}

func checkPasswordFlags(flags passwordFlags) error {
	if flags.password != "" && flags.passwordFile != "" {
		return app.Usagef("--password and --password-file are mutually exclusive")
	}
	return nil
}

// readCandidates takes --password, else --password-file, else a terminal prompt, which keeps the password out of
// shell history and the process list.
func readCandidates(ctx context.Context, flags passwordFlags, stdin *os.File, stderr io.Writer) ([]string, error) {
	switch {
	case flags.password != "":
		return []string{flags.password}, nil
	case flags.passwordFile != "":
		return recovery.ReadCandidateFile(flags.passwordFile)
	case !term.IsTerminal(int(stdin.Fd())):
		return nil, errors.New("password is required; use --password or --password-file when stdin is not a terminal")
	}
	password, err := promptPassword(ctx, stdin, stderr)
	if err != nil {
		return nil, err
	}
	return []string{password}, nil
}

type typedPassword struct {
	password []byte
	err      error
}

// promptPassword reads one password without echo. A pending terminal read cannot be interrupted, so ctx ends the wait
// instead and restores the terminal, and the read ends with the process.
func promptPassword(ctx context.Context, stdin *os.File, stderr io.Writer) (string, error) {
	fileDescriptor := int(stdin.Fd())
	state, err := term.GetState(fileDescriptor)
	if err != nil {
		return "", fmt.Errorf("read the password: %w", err)
	}
	typed := make(chan typedPassword, 1)
	fmt.Fprint(stderr, "Password: ")
	go func() {
		password, err := term.ReadPassword(fileDescriptor)
		typed <- typedPassword{password: password, err: err}
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(stderr)
		return "", errors.Join(fmt.Errorf("password prompt stopped: %w", ctx.Err()), term.Restore(fileDescriptor, state))
	case answer := <-typed:
		fmt.Fprintln(stderr)
		defer clear(answer.password)
		if answer.err != nil {
			return "", answer.err
		}
		if len(answer.password) == 0 {
			return "", errors.New("password cannot be empty")
		}
		return string(answer.password), nil
	}
}
