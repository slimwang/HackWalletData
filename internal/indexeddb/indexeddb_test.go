package indexeddb

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// recordKey is the key of the record keyed [value] in object store 12 of database 2.
func recordKey(value string) []byte {
	return append([]byte{0, 2, 12, ObjectStoreDataIndexID}, ArrayKey(StringKey(value))...)
}

func TestComparerUsesSemanticStringOrdering(t *testing.T) {
	comparer := Comparer{}
	assert.Negative(t, comparer.Compare(recordKey("aa"), recordKey("z")), "aa sorts before z despite its length")
	assert.Positive(t, comparer.Compare(recordKey("z"), recordKey("aa")))
	assert.Zero(t, comparer.Compare(recordKey("secrets-id"), recordKey("secrets-id")))
	assert.Equal(t, "idb_cmp1", comparer.Name())
}

func TestDecodeKeyPrefix(t *testing.T) {
	prefix, rest, ok := DecodeKeyPrefix(recordKey("x"))
	assert.True(t, ok)
	assert.Equal(t, KeyPrefix{DatabaseID: 2, ObjectStoreID: 12, IndexID: ObjectStoreDataIndexID}, prefix)
	assert.Equal(t, []byte{4, 1, 1, 1, 0, 'x'}, rest)

	_, _, ok = DecodeKeyPrefix(nil)
	assert.False(t, ok)
	_, _, ok = DecodeKeyPrefix([]byte{0xff})
	assert.False(t, ok, "a header promising more bytes than the key holds")
}

func TestStringKeyCountsUTF16CodeUnits(t *testing.T) {
	assert.Equal(t, []byte{byte(KeyTypeString), 2, 0, 'i', 0, 'd'}, StringKey("id"))
	assert.Equal(t, []byte{byte(KeyTypeString), 2, 0xd8, 0x3d, 0xde, 0x00}, StringKey("\U0001F600"), "a surrogate pair")
}

func TestArrayKeyPrefixesItsElementCount(t *testing.T) {
	assert.Equal(t, []byte{byte(KeyTypeArray), 0}, ArrayKey())
	assert.Equal(t, append([]byte{byte(KeyTypeArray), 2}, append(StringKey("a"), StringKey("b")...)...),
		ArrayKey(StringKey("a"), StringKey("b")))
}
