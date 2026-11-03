package log

// Level is the severity of a log line. Higher levels are always shown; the
// lowest shown level is the logger's minimum, which defaults to InfoLevel.
type Level int32

const (
	DebugLevel Level = iota + 1
	InfoLevel
	WarnLevel
	ErrorLevel
)

func (l Level) String() string {
	switch l {
	case DebugLevel:
		return "DBG"
	case InfoLevel:
		return "INF"
	case WarnLevel:
		return "WRN"
	case ErrorLevel:
		return "ERR"
	default:
		return "???"
	}
}
