package bundle

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestRecord(t *testing.T, raw string) Record {
	t.Helper()
	record, err := NewRecord(Record{Wallet: "trust", Browser: "chrome", Profile: "Default", Format: "f", RawVault: []byte(raw)})
	require.NoError(t, err)
	return record
}

func TestVaultIDDependsOnTheJSONValueNotItsEncoding(t *testing.T) {
	record := newTestRecord(t, `{"b":1,"a":"x&y"}`)

	reencoded := record
	reencoded.RawVault = []byte("{\n  \"a\": \"x\\u0026y\",\n  \"b\": 1\n}")

	require.NoError(t, reencoded.Validate())
	assert.JSONEq(t, `{"b":1,"a":"x&y"}`, string(record.RawVault))
}

func TestNewRecordIgnoresAGivenID(t *testing.T) {
	given, err := NewRecord(Record{ID: "vault-forged", Wallet: "trust", Format: "f", RawVault: []byte(`{}`)})
	require.NoError(t, err)

	assert.NotEqual(t, "vault-forged", given.ID)
	require.NoError(t, given.Validate())
}

func TestNewRecordCompactsACopyOfTheRawVault(t *testing.T) {
	raw := []byte(`{ "data" : "abc" }`)
	original := bytes.Clone(raw)
	record, err := NewRecord(Record{Wallet: "trust", Format: "f", RawVault: raw})
	require.NoError(t, err)

	assert.Equal(t, original, raw, "the caller's raw vault was compacted in place")
	assert.NotContains(t, string(record.RawVault), " ")
}

func TestValidateRejectsChangedContents(t *testing.T) {
	record := newTestRecord(t, `{"data":"abc"}`)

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
	_, err := NewRecord(Record{Wallet: "trust", Format: "f", RawVault: []byte(`{"a":1,"a":2}`)})

	require.ErrorContains(t, err, "duplicate object member name")
}
