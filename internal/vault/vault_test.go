package vault

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVaultIDDependsOnTheJSONValueNotItsEncoding(t *testing.T) {
	record, err := NewRecord("trust", "chrome", "Default", "f", []byte(`{"b":1,"a":"x&y"}`))
	require.NoError(t, err)

	reencoded := record
	reencoded.RawVault = []byte("{\n  \"a\": \"x\\u0026y\",\n  \"b\": 1\n}")

	require.NoError(t, reencoded.Validate())
	assert.JSONEq(t, `{"b":1,"a":"x&y"}`, string(record.RawVault))
}

func TestValidateRejectsChangedContents(t *testing.T) {
	record, err := NewRecord("trust", "chrome", "Default", "f", []byte(`{"data":"abc"}`))
	require.NoError(t, err)

	for name, change := range map[string]func(*Record){
		"raw vault": func(r *Record) { r.RawVault = []byte(`{"data":"abd"}`) },
		"profile":   func(r *Record) { r.Profile = "Profile 1" },
	} {
		changed := record
		change(&changed)
		assert.ErrorContainsf(t, changed.Validate(), "does not match its contents", "changed %s", name)
	}
}

func TestNewRecordRejectsJSONWithoutACanonicalForm(t *testing.T) {
	_, err := NewRecord("trust", "chrome", "Default", "f", []byte(`{"a":1,"a":2}`))

	require.ErrorContains(t, err, "duplicate object member name")
}
