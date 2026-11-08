// Package storedjson reads the JSON values wallet extensions persist, some of which keep their JSON inside a string.
package storedjson

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Unquote returns the JSON a stored value holds, unwrapping it once when it was persisted as a JSON-encoded string.
func Unquote(value []byte) ([]byte, error) {
	if !json.Valid(value) {
		return nil, errors.New("stored value is not JSON")
	}
	if value[0] != '"' {
		return bytes.Clone(value), nil
	}
	var inner string
	if err := json.Unmarshal(value, &inner); err != nil {
		return nil, err
	}
	if !json.Valid([]byte(inner)) {
		return nil, errors.New("stored string does not hold JSON")
	}
	return []byte(inner), nil
}
