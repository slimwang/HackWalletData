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

func SetVerbose(verbose bool) {
	minLevel := infoLevel
	if verbose {
		minLevel = debugLevel
	}
	std.minLevel.Store(int32(minLevel))
}

func SetOutput(out io.Writer) {
	std.mu.Lock()
	defer std.mu.Unlock()
	std.out = out
}

func Debugf(format string, args ...any) { std.logf(debugLevel, format, args...) }

func Infof(format string, args ...any) { std.logf(infoLevel, format, args...) }

func Warnf(format string, args ...any) { std.logf(warnLevel, format, args...) }

func Errorf(format string, args ...any) { std.logf(errorLevel, format, args...) }

const callerSkip = 2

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
