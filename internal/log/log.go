package log

import (
	"fmt"
	"io"
	"os"
)

var defaultLogger = newLogger(os.Stderr)

// SetVerbose lowers the default logger to DebugLevel, as the -v flag does.
func SetVerbose() {
	defaultLogger.SetLevel(DebugLevel)
}

// SetOutput redirects the default logger, so the command layer can send every
// log line to the same stderr it was handed and tests can capture it.
func SetOutput(out io.Writer) {
	defaultLogger.mutex.Lock()
	defaultLogger.out = out
	defaultLogger.mutex.Unlock()
}

func Debugf(format string, args ...any) {
	defaultLogger.logMsg(DebugLevel, fmt.Sprintf(format, args...))
}

func Infof(format string, args ...any) {
	defaultLogger.logMsg(InfoLevel, fmt.Sprintf(format, args...))
}

func Warnf(format string, args ...any) {
	defaultLogger.logMsg(WarnLevel, fmt.Sprintf(format, args...))
}

func Errorf(format string, args ...any) {
	defaultLogger.logMsg(ErrorLevel, fmt.Sprintf(format, args...))
}
