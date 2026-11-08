package app

import "fmt"

// UsageError is a command-line misuse; the command layer maps it to exit code 2.
type UsageError struct{ err error }

func (e *UsageError) Error() string { return e.err.Error() }
func (e *UsageError) Unwrap() error { return e.err }

// Usagef reports a command-line misuse with a formatted message.
func Usagef(format string, args ...any) error {
	return &UsageError{fmt.Errorf(format, args...)}
}

// PartialError marks a run that produced a valid result but also failed something; the command layer maps it
// to exit code 3.
type PartialError struct{ err error }

func (e *PartialError) Error() string { return e.err.Error() }
func (e *PartialError) Unwrap() error { return e.err }

// Partialf reports a partial result with a formatted message.
func Partialf(format string, args ...any) error {
	return &PartialError{fmt.Errorf(format, args...)}
}
