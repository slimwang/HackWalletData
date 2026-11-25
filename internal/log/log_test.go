package log

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

// capture sends every line to a buffer until the test ends.
func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	saved := std
	t.Cleanup(func() { std = saved })
	var buffer bytes.Buffer
	std = newLogger(&buffer)
	return &buffer
}

func TestDefaultLevelSuppressesDebug(t *testing.T) {
	buffer := capture(t)

	Debugf("debug msg")
	assert.Empty(t, buffer.String(), "debug must be suppressed at the default level")
	Infof("info msg")

	assert.Equal(t, "[INF] info msg\n", buffer.String())
}

func TestErrorIsNeverSuppressed(t *testing.T) {
	buffer := capture(t)

	Errorf("boom %d", 1)

	assert.Equal(t, "[ERR] boom 1\n", buffer.String())
}

func TestVerboseDebugIncludesTheCallersFileAndLine(t *testing.T) {
	buffer := capture(t)
	SetVerbose(true)

	Debugf("located")

	assert.Regexp(t, `^\[DBG\] log_test\.go:\d+: located\n$`, buffer.String())
}

func TestSetVerboseFalseHidesDebugAgain(t *testing.T) {
	buffer := capture(t)
	SetVerbose(true)
	SetVerbose(false)

	Debugf("hidden")

	assert.Empty(t, buffer.String())
}

func TestMultilineMessageIsIndented(t *testing.T) {
	buffer := capture(t)

	Warnf("line1\nline2\nline3\n")

	assert.Equal(t, "[WRN] line1\n      line2\n      line3\n", buffer.String())
}

func TestSetOutputRedirectsEveryLine(t *testing.T) {
	capture(t)
	var redirected bytes.Buffer

	SetOutput(&redirected)
	Infof("moved")

	assert.Equal(t, "[INF] moved\n", redirected.String())
}
