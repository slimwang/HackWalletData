// Package log is HackWalletData's leveled logger, shared in shape with HackBrowserData: levels DBG, INF, WRN, ERR;
// INF by default, DBG with -v. Debug lines carry file:line. Every line goes to one writer, stderr unless the
// command layer redirects it. No secret is ever passed to it: candidates and mnemonics stay off this path.
package log

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

type level int32

const (
	debugLevel level = iota + 1
	infoLevel
	warnLevel
	errorLevel
)

func (l level) String() string {
	switch l {
	case debugLevel:
		return "DBG"
	case infoLevel:
		return "INF"
	case warnLevel:
		return "WRN"
	case errorLevel:
		return "ERR"
	default:
		return "???"
	}
}

// std is the logger every function writes through.
var std = newLogger(os.Stderr)

type logger struct {
	mu       sync.Mutex
	out      io.Writer
	minLevel atomic.Int32
}

func newLogger(out io.Writer) *logger {
	created := &logger{out: out}
	created.minLevel.Store(int32(infoLevel))
	return created
}

// SetVerbose shows debug lines when verbose is set, as -v does, and hides them otherwise.
func SetVerbose(verbose bool) {
	minLevel := infoLevel
	if verbose {
		minLevel = debugLevel
	}
	std.minLevel.Store(int32(minLevel))
}

// SetOutput redirects every line, so the command layer can send them to the stderr it was handed.
func SetOutput(out io.Writer) {
	std.mu.Lock()
	defer std.mu.Unlock()
	std.out = out
}

// Debugf logs a line shown only with -v.
func Debugf(format string, args ...any) { std.logf(debugLevel, format, args...) }

// Infof logs a progress line.
func Infof(format string, args ...any) { std.logf(infoLevel, format, args...) }

// Warnf logs a problem the run continues past.
func Warnf(format string, args ...any) { std.logf(warnLevel, format, args...) }

// Errorf logs the failure that ends the run.
func Errorf(format string, args ...any) { std.logf(errorLevel, format, args...) }

// callerSkip skips logf and the Debugf that called it, so a debug line names its caller's file.
const callerSkip = 2

// continuation lines a message's later lines up under its first, past the "[DBG] " label.
const continuation = "      "

func (l *logger) logf(lvl level, format string, args ...any) {
	if lvl < level(l.minLevel.Load()) {
		return
	}
	message := strings.TrimRight(fmt.Sprintf(format, args...), "\n")
	message = strings.ReplaceAll(message, "\n", "\n"+continuation)
	label := "[" + lvl.String() + "]"
	line := label + " " + message + "\n"
	if lvl == debugLevel {
		file, lineNumber := "???", 0
		if _, path, number, ok := runtime.Caller(callerSkip); ok {
			file, lineNumber = filepath.Base(path), number
		}
		line = fmt.Sprintf("%s %s:%d: %s\n", label, file, lineNumber, message)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, line)
}
