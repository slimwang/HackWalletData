package app

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// indentJSON renders v as inspect prints it and restore writes it: indented, deterministic, newline-terminated.
func indentJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
