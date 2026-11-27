package storedjson

import (
	"bytes"
	"encoding/json"
	"errors"
)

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
