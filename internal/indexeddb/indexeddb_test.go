package indexeddb

import (
	"bytes"
	"encoding/binary"
	"math"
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
	assert.Equal(t, []byte{byte(keyTypeString), 2, 0, 'i', 0, 'd'}, StringKey("id"))
	assert.Equal(t, []byte{byte(keyTypeString), 2, 0xd8, 0x3d, 0xde, 0x00}, StringKey("\U0001F600"), "a surrogate pair")
}

// prefixed puts the suffix parts under one-byte database, object store and index IDs.
func prefixed(databaseID, objectStoreID, indexID byte, suffix ...[]byte) []byte {
	key := []byte{0, databaseID, objectStoreID, indexID}
	for _, part := range suffix {
		key = append(key, part...)
	}
	return key
}

func floatKey(typeByte keyType, value float64) []byte {
	return binary.LittleEndian.AppendUint64([]byte{byte(typeByte)}, math.Float64bits(value))
}

func binaryKey(value ...byte) []byte {
	return append(binary.AppendUvarint([]byte{byte(keyTypeBinary)}, uint64(len(value))), value...)
}

func uvarint(value uint64) []byte { return binary.AppendUvarint(nil, value) }

// metadataString is a string as metadata keys encode it: a string key without its type byte.
func metadataString(value string) []byte { return StringKey(value)[1:] }

// assertAscending checks that Compare sorts keys in the order given, both ways round.
func assertAscending(t *testing.T, keys ...[]byte) {
	t.Helper()
	comparer := Comparer{}
	for i := range keys {
		assert.Zero(t, comparer.Compare(keys[i], keys[i]), "key %d against itself", i)
		for j := i + 1; j < len(keys); j++ {
			assert.Negative(t, comparer.Compare(keys[i], keys[j]), "key %d before key %d", i, j)
			assert.Positive(t, comparer.Compare(keys[j], keys[i]), "key %d after key %d", j, i)
		}
	}
}

// IndexedDB sorts key types MinKey, Number, Date, String, Binary, Array, then the invalid key, whatever their type
// bytes, and arrays element by element before their length.
func TestComparerOrdersRecordKeysAsIndexedDB(t *testing.T) {
	record := func(key []byte) []byte { return prefixed(2, 12, ObjectStoreDataIndexID, key) }
	assertAscending(t,
		record([]byte{byte(keyTypeMinKey)}),
		record(floatKey(keyTypeNumber, -1)), record(floatKey(keyTypeNumber, 0)), record(floatKey(keyTypeNumber, 1.5)),
		record(floatKey(keyTypeDate, 0)), record(floatKey(keyTypeDate, 1e12)),
		record(StringKey("")), record(StringKey("aa")), record(StringKey("b")),
		record(binaryKey()), record(binaryKey(0)), record(binaryKey(0, 1)), record(binaryKey(1)),
		record(ArrayKey()), record(ArrayKey(StringKey("a"))), record(ArrayKey(StringKey("a"), floatKey(keyTypeNumber, 1))),
		record(ArrayKey(StringKey("b"))),
		record([]byte{byte(keyTypeNull)}),
	)
}

func TestComparerOrdersByPrefixFirst(t *testing.T) {
	assertAscending(t,
		prefixed(0, 0, 0, []byte{databaseNameType}, metadataString("z"), metadataString("z")),
		prefixed(1, 0, 0, []byte{objectStoreNamesType}, metadataString("z")),
		prefixed(1, 1, ObjectStoreDataIndexID, StringKey("z")),
		prefixed(1, 1, ObjectStoreDataIndexID+1, StringKey("a")),
		prefixed(1, 2, ObjectStoreDataIndexID, StringKey("a")),
		prefixed(2, 1, ObjectStoreDataIndexID, StringKey("a")),
	)
}

// Global metadata sorts by type byte, then free-list IDs as numbers, and database names by origin, then name. As
// little-endian varints, 256 starts with a smaller byte than 129, and a shorter string with a smaller length.
func TestComparerOrdersGlobalMetadata(t *testing.T) {
	global := func(suffix ...[]byte) []byte { return prefixed(0, 0, 0, suffix...) }
	assertAscending(t,
		global([]byte{0}),
		global([]byte{1}),
		global([]byte{databaseFreeListType}, uvarint(129)),
		global([]byte{databaseFreeListType}, uvarint(256)),
		global([]byte{databaseNameType}, metadataString("https://ab"), metadataString("z")),
		global([]byte{databaseNameType}, metadataString("https://b"), metadataString("a")),
		global([]byte{databaseNameType}, metadataString("https://b"), metadataString("b")),
	)
}

func TestComparerOrdersDatabaseMetadata(t *testing.T) {
	database := func(suffix ...[]byte) []byte { return prefixed(2, 0, 0, suffix...) }
	assertAscending(t,
		database([]byte{0}),
		database([]byte{objectStoreMetaDataType}, uvarint(129), []byte{0}),
		database([]byte{objectStoreMetaDataType}, uvarint(129), []byte{1}),
		database([]byte{objectStoreMetaDataType}, uvarint(256), []byte{0}),
		database([]byte{indexMetaDataType}, uvarint(1), uvarint(30), []byte{0}),
		database([]byte{indexMetaDataType}, uvarint(1), uvarint(31), []byte{0}),
		database([]byte{indexMetaDataType}, uvarint(2), uvarint(30), []byte{0}),
		database([]byte{objectStoreFreeListType}, uvarint(129)),
		database([]byte{objectStoreFreeListType}, uvarint(256)),
		database([]byte{indexFreeListType}, uvarint(1), uvarint(30)),
		database([]byte{indexFreeListType}, uvarint(1), uvarint(31)),
		database([]byte{objectStoreNamesType}, metadataString("ab")),
		database([]byte{objectStoreNamesType}, metadataString("b")),
		database([]byte{indexNamesType}, uvarint(1), metadataString("b")),
		database([]byte{indexNamesType}, uvarint(2), metadataString("a")),
	)
}

// Index entries sort by the indexed key, then the record's primary key, then the sequence number.
func TestComparerOrdersIndexData(t *testing.T) {
	entry := func(indexed []byte, sequence uint64, primary []byte) []byte {
		return prefixed(2, 12, minimumIndexID, indexed, uvarint(sequence), primary)
	}
	assertAscending(t,
		entry(StringKey("a"), 9, StringKey("a")),
		entry(StringKey("a"), 1, StringKey("b")),
		entry(StringKey("a"), 2, StringKey("b")),
		entry(StringKey("b"), 1, StringKey("a")),
	)
}

// A key too short for its prefix, or with an unknown or truncated payload, falls back to byte order.
func TestComparerFallsBackToByteOrderForMalformedKeys(t *testing.T) {
	comparer := Comparer{}
	for _, pair := range [][2][]byte{
		{nil, prefixed(2, 12, ObjectStoreDataIndexID, StringKey("a"))},
		{[]byte{0xff}, []byte{0xff, 0}},
		{prefixed(2, 12, ObjectStoreDataIndexID, []byte{9}), prefixed(2, 12, ObjectStoreDataIndexID, []byte{10})},
		{
			prefixed(2, 12, ObjectStoreDataIndexID, []byte{byte(keyTypeNumber), 1, 2}),
			prefixed(2, 12, ObjectStoreDataIndexID, []byte{byte(keyTypeNumber), 1, 3}),
		},
		{prefixed(0, 0, 0, []byte{databaseFreeListType}), prefixed(0, 0, 0, []byte{databaseFreeListType, 1})},
	} {
		want := bytes.Compare(pair[0], pair[1])
		assert.Equal(t, want, comparer.Compare(pair[0], pair[1]), "%x against %x", pair[0], pair[1])
		assert.Equal(t, -want, comparer.Compare(pair[1], pair[0]), "%x against %x", pair[1], pair[0])
	}
}

func TestArrayKeyPrefixesItsElementCount(t *testing.T) {
	assert.Equal(t, []byte{byte(keyTypeArray), 0}, ArrayKey())
	assert.Equal(t, append([]byte{byte(keyTypeArray), 2}, append(StringKey("a"), StringKey("b")...)...),
		ArrayKey(StringKey("a"), StringKey("b")))
}
