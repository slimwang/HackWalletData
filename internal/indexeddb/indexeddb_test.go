package indexeddb

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// stringKey encodes value as an IndexedDB string key in object store 1 of database 2: UTF-16BE code units.
func stringKey(value string) []byte {
	key := []byte{0, 2, 12, 1, 4, 1, 1, byte(len(value))}
	for _, character := range []byte(value) {
		key = append(key, 0, character)
	}
	return key
}

func TestComparerUsesSemanticStringOrdering(t *testing.T) {
	comparer := Comparer{}
	assert.Negative(t, comparer.Compare(stringKey("aa"), stringKey("z")), "aa sorts before z despite its length")
	assert.Positive(t, comparer.Compare(stringKey("z"), stringKey("aa")))
	assert.Zero(t, comparer.Compare(stringKey("secrets-id"), stringKey("secrets-id")))
	assert.Equal(t, "idb_cmp1", comparer.Name())
}

func TestDecodeKeyPrefix(t *testing.T) {
	prefix, rest, ok := DecodeKeyPrefix(stringKey("x"))
	assert.True(t, ok)
	assert.Equal(t, KeyPrefix{DatabaseID: 2, ObjectStoreID: 12, IndexID: 1}, prefix)
	assert.Equal(t, []byte{4, 1, 1, 1, 0, 'x'}, rest)

	_, _, ok = DecodeKeyPrefix(nil)
	assert.False(t, ok)
	_, _, ok = DecodeKeyPrefix([]byte{0xff})
	assert.False(t, ok, "a header promising more bytes than the key holds")
}
