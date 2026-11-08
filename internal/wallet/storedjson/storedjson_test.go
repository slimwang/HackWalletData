package storedjson

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnquote(t *testing.T) {
	for _, testCase := range []struct {
		name, value, want string
	}{
		{"object", `{"data":"x"}`, `{"data":"x"}`},
		{"JSON-encoded string", `"{\"data\":\"x\"}"`, `{"data":"x"}`},
		{"null", `null`, `null`},
	} {
		got, err := Unquote([]byte(testCase.value))
		require.NoErrorf(t, err, testCase.name)
		assert.Equalf(t, testCase.want, string(got), testCase.name)
	}
	for _, value := range []string{``, `{`, `"not JSON inside"`, `""`} {
		_, err := Unquote([]byte(value))
		assert.Errorf(t, err, "%q", value)
	}
}
