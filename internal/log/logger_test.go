package log

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultLevelSuppressesDebug(t *testing.T) {
	var buffer bytes.Buffer
	testLogger := newLogger(&buffer)
	testLogger.Debugf("debug msg")
	assert.Empty(t, buffer.String(), "Debug must be suppressed at the default InfoLevel")
	testLogger.Infof("info msg")
	assert.Equal(t, "[INF] info msg\n", buffer.String())
}

func TestSetVerboseEnablesDebug(t *testing.T) {
	var buffer bytes.Buffer
	testLogger := newLogger(&buffer)
	assert.False(t, testLogger.canLogAt(DebugLevel), "Debug must be suppressed before SetLevel(DebugLevel)")
	testLogger.SetLevel(DebugLevel)
	assert.True(t, testLogger.canLogAt(DebugLevel), "Debug must be enabled after SetLevel(DebugLevel)")
}

func TestErrorIsNeverSuppressed(t *testing.T) {
	var buffer bytes.Buffer
	testLogger := newLogger(&buffer)
	testLogger.Errorf("boom %d", 1)
	assert.Equal(t, "[ERR] boom 1\n", buffer.String())
}

func TestDebugIncludesFileLine(t *testing.T) {
	var buffer bytes.Buffer
	testLogger := newLogger(&buffer)
	testLogger.SetLevel(DebugLevel)
	testLogger.Debugf("located")
	assert.Regexp(t, `^\[DBG\] logger_test\.go:\d+: located\n$`, buffer.String())
}

func TestMultilineMessageIsIndented(t *testing.T) {
	var buffer bytes.Buffer
	testLogger := newLogger(&buffer)
	testLogger.Warnf("line1\nline2\nline3")
	assert.Equal(t, "[WRN] line1\n      line2\n      line3\n", buffer.String())
}

func TestSetLevelOutOfRangePanics(t *testing.T) {
	testLogger := newLogger(io.Discard)
	for _, level := range []Level{DebugLevel - 1, ErrorLevel + 1} {
		assert.Panics(t, func() { testLogger.SetLevel(level) }, "SetLevel(%d) should panic", level)
	}
}
