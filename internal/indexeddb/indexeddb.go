// Package indexeddb reads the key encoding of Chrome's IndexedDB LevelDB backing store.
package indexeddb

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"math"
	"unicode/utf16"
)

// KeyType is the byte an encoded IndexedDB key starts with.
type KeyType byte

// Key types, from Chrome's content/browser/indexed_db key encoding.
const (
	KeyTypeNull   KeyType = 0 // also the encoding of an invalid key
	KeyTypeString KeyType = 1
	KeyTypeDate   KeyType = 2
	KeyTypeNumber KeyType = 3
	KeyTypeArray  KeyType = 4
	KeyTypeMinKey KeyType = 5
	KeyTypeBinary KeyType = 6
)

// Index IDs of the records an object store keeps under its own prefix.
const (
	ObjectStoreDataIndexID = 1  // the object store's records
	blobEntryIndexID       = 3  // the last of the object store's own indexes
	minimumIndexID         = 30 // the first ID a user-defined index can have
)

// Metadata types, the byte that follows a metadata key's prefix.
const (
	databaseFreeListType = 100 // global metadata: obsolete database free-list entry
	databaseNameType     = 201 // global metadata: origin and database name

	objectStoreMetaDataType = 50  // database metadata: object store ID and metadata type
	indexMetaDataType       = 100 // database metadata: object store ID, index ID and metadata type
	objectStoreFreeListType = 150 // database metadata: obsolete object-store free-list entry
	indexFreeListType       = 151 // database metadata: obsolete index free-list entry
	objectStoreNamesType    = 200 // database metadata: object store name
	indexNamesType          = 201 // database metadata: object store ID and index name
)

// StringKey encodes value the way IndexedDB keys a string: its type, its length in UTF-16 code units, then
// those units big-endian.
func StringKey(value string) []byte {
	units := utf16.Encode([]rune(value))
	key := binary.AppendUvarint([]byte{byte(KeyTypeString)}, uint64(len(units)))
	for _, unit := range units {
		key = binary.BigEndian.AppendUint16(key, unit)
	}
	return key
}

// ArrayKey encodes an IndexedDB array key from its already encoded elements.
func ArrayKey(elements ...[]byte) []byte {
	key := binary.AppendUvarint([]byte{byte(KeyTypeArray)}, uint64(len(elements)))
	for _, element := range elements {
		key = append(key, element...)
	}
	return key
}

// Comparer is Chrome's legacy idb_cmp1 key ordering, which opening an IndexedDB LevelDB requires.
// A correct ordering matters even for a full scan, as LevelDB merges entries from several tables and logs.
type Comparer struct{}

func (Comparer) Compare(a, b []byte) int {
	prefixA, suffixA, okA := DecodeKeyPrefix(a)
	prefixB, suffixB, okB := DecodeKeyPrefix(b)
	if !okA || !okB {
		return bytes.Compare(a, b)
	}
	if result := cmp.Compare(prefixA.DatabaseID, prefixB.DatabaseID); result != 0 {
		return result
	}
	if result := cmp.Compare(prefixA.ObjectStoreID, prefixB.ObjectStoreID); result != 0 {
		return result
	}
	if result := cmp.Compare(prefixA.IndexID, prefixB.IndexID); result != 0 {
		return result
	}

	switch {
	case prefixA.DatabaseID == 0 && prefixA.ObjectStoreID == 0 && prefixA.IndexID == 0:
		if result, ok := compareGlobalMetadata(suffixA, suffixB); ok {
			return result
		}
	case prefixA.DatabaseID > 0 && prefixA.ObjectStoreID == 0 && prefixA.IndexID == 0:
		if result, ok := compareDatabaseMetadata(suffixA, suffixB); ok {
			return result
		}
	case prefixA.DatabaseID > 0 && prefixA.ObjectStoreID > 0 &&
		prefixA.IndexID >= ObjectStoreDataIndexID && prefixA.IndexID <= blobEntryIndexID:
		if result, _, _, ok := compareEncodedIDBKey(suffixA, suffixB); ok {
			return result
		}
	case prefixA.DatabaseID > 0 && prefixA.ObjectStoreID > 0 && prefixA.IndexID >= minimumIndexID:
		if result, ok := compareIndexData(suffixA, suffixB); ok {
			return result
		}
	}
	return bytes.Compare(suffixA, suffixB)
}

func (Comparer) Name() string { return "idb_cmp1" }

func (Comparer) Separator(_, _, _ []byte) []byte { return nil }

func (Comparer) Successor(_, _ []byte) []byte { return nil }

// KeyPrefix is the database, object store and index a key belongs to.
type KeyPrefix struct {
	DatabaseID    uint64
	ObjectStoreID uint64
	IndexID       uint64
}

// DecodeKeyPrefix splits a key into its prefix and the encoded rest; ok is false for a key too short to hold one.
func DecodeKeyPrefix(key []byte) (KeyPrefix, []byte, bool) {
	if len(key) == 0 {
		return KeyPrefix{}, nil, false
	}
	header := key[0]
	databaseBytes := int(header>>5) + 1
	objectStoreBytes := int((header>>2)&7) + 1
	indexBytes := int(header&3) + 1
	prefixBytes := 1 + databaseBytes + objectStoreBytes + indexBytes
	if prefixBytes > len(key) {
		return KeyPrefix{}, nil, false
	}
	offset := 1
	databaseID := decodeLittleEndian(key[offset : offset+databaseBytes])
	offset += databaseBytes
	objectStoreID := decodeLittleEndian(key[offset : offset+objectStoreBytes])
	offset += objectStoreBytes
	indexID := decodeLittleEndian(key[offset : offset+indexBytes])
	return KeyPrefix{DatabaseID: databaseID, ObjectStoreID: objectStoreID, IndexID: indexID}, key[prefixBytes:], true
}

func decodeLittleEndian(value []byte) uint64 {
	var result uint64
	for i, item := range value {
		result |= uint64(item) << (8 * i)
	}
	return result
}

func compareGlobalMetadata(a, b []byte) (int, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, false
	}
	if typeA != typeB {
		return int(typeA) - int(typeB), true
	}
	switch typeA {
	case databaseFreeListType:
		idA, restA, okA := takeUvarint(restA)
		idB, restB, okB := takeUvarint(restB)
		if !okA || !okB || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return cmp.Compare(idA, idB), true
	case databaseNameType:
		result, restA, restB, ok := compareEncodedString(restA, restB)
		if !ok || result != 0 {
			return result, ok
		}
		result, restA, restB, ok = compareEncodedString(restA, restB)
		if !ok || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return result, true
	default:
		return bytes.Compare(restA, restB), true
	}
}

func compareDatabaseMetadata(a, b []byte) (int, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, false
	}
	if typeA != typeB {
		return int(typeA) - int(typeB), true
	}
	switch typeA {
	case objectStoreMetaDataType:
		return compareVarintFields(restA, restB, 1, true)
	case indexMetaDataType:
		return compareVarintFields(restA, restB, 2, true)
	case objectStoreFreeListType:
		return compareVarintFields(restA, restB, 1, false)
	case indexFreeListType:
		return compareVarintFields(restA, restB, 2, false)
	case objectStoreNamesType:
		result, restA, restB, ok := compareEncodedString(restA, restB)
		return requireConsumed(result, restA, restB, ok)
	case indexNamesType:
		storeA, restA, okA := takeUvarint(restA)
		storeB, restB, okB := takeUvarint(restB)
		if !okA || !okB {
			return 0, false
		}
		if result := cmp.Compare(storeA, storeB); result != 0 {
			return result, true
		}
		result, restA, restB, ok := compareEncodedString(restA, restB)
		return requireConsumed(result, restA, restB, ok)
	default:
		return bytes.Compare(restA, restB), true
	}
}

func compareVarintFields(a, b []byte, count int, trailingByte bool) (int, bool) {
	for range count {
		valueA, restA, okA := takeUvarint(a)
		valueB, restB, okB := takeUvarint(b)
		if !okA || !okB {
			return 0, false
		}
		a, b = restA, restB
		if result := cmp.Compare(valueA, valueB); result != 0 {
			return result, true
		}
	}
	if trailingByte {
		valueA, restA, okA := takeByte(a)
		valueB, restB, okB := takeByte(b)
		if !okA || !okB || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return int(valueA) - int(valueB), true
	}
	if len(a) != 0 || len(b) != 0 {
		return 0, false
	}
	return 0, true
}

func compareIndexData(a, b []byte) (int, bool) {
	result, restA, restB, ok := compareEncodedIDBKey(a, b)
	if !ok || result != 0 {
		return result, ok
	}
	sequenceA, nextA, hasSequenceA := takeUvarint(restA)
	sequenceB, nextB, hasSequenceB := takeUvarint(restB)
	if !hasSequenceA || !hasSequenceB {
		return cmp.Compare(len(restA), len(restB)), true
	}
	restA, restB = nextA, nextB
	if len(restA) == 0 || len(restB) == 0 {
		return cmp.Compare(len(restA), len(restB)), true
	}
	result, _, _, ok = compareEncodedIDBKey(restA, restB)
	if !ok || result != 0 {
		return result, ok
	}
	return cmp.Compare(sequenceA, sequenceB), true
}

func compareEncodedIDBKey(a, b []byte) (int, []byte, []byte, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, nil, nil, false
	}
	rankA, okA := keyTypeRank(KeyType(typeA))
	rankB, okB := keyTypeRank(KeyType(typeB))
	if !okA || !okB {
		return 0, nil, nil, false
	}
	if rankA != rankB {
		return cmp.Compare(rankA, rankB), restA, restB, true
	}
	switch KeyType(typeA) {
	case KeyTypeNull, KeyTypeMinKey: // sentinels without a payload
		return 0, restA, restB, true
	case KeyTypeArray:
		countA, restA, okA := takeUvarint(restA)
		countB, restB, okB := takeUvarint(restB)
		if !okA || !okB {
			return 0, nil, nil, false
		}
		shared := min(countB, countA)
		for range shared {
			result, nextA, nextB, ok := compareEncodedIDBKey(restA, restB)
			if !ok || result != 0 {
				return result, nextA, nextB, ok
			}
			restA, restB = nextA, nextB
		}
		return cmp.Compare(countA, countB), restA, restB, true
	case KeyTypeBinary:
		return compareLengthPrefixedBytes(restA, restB, 1)
	case KeyTypeString: // UTF-16BE code units
		return compareLengthPrefixedBytes(restA, restB, 2)
	case KeyTypeDate, KeyTypeNumber: // host-endian IEEE754 in the legacy format
		if len(restA) < 8 || len(restB) < 8 {
			return 0, nil, nil, false
		}
		valueA := math.Float64frombits(binary.LittleEndian.Uint64(restA[:8]))
		valueB := math.Float64frombits(binary.LittleEndian.Uint64(restB[:8]))
		return cmp.Compare(valueA, valueB), restA[8:], restB[8:], true
	default:
		return 0, nil, nil, false
	}
}

// keyTypeRank is the order IndexedDB sorts key types in: the minimum sentinel first, the null sentinel last.
func keyTypeRank(keyType KeyType) (int, bool) {
	switch keyType {
	case KeyTypeMinKey:
		return -1, true
	case KeyTypeNumber:
		return 0, true
	case KeyTypeDate:
		return 1, true
	case KeyTypeString:
		return 2, true
	case KeyTypeBinary:
		return 3, true
	case KeyTypeArray:
		return 4, true
	case KeyTypeNull:
		return 5, true
	default:
		return 0, false
	}
}

func compareEncodedString(a, b []byte) (int, []byte, []byte, bool) {
	return compareLengthPrefixedBytes(a, b, 2)
}

func compareLengthPrefixedBytes(a, b []byte, width int) (int, []byte, []byte, bool) {
	bytesA, restA, okA := takeLengthPrefixedRun(a, width)
	bytesB, restB, okB := takeLengthPrefixedRun(b, width)
	if !okA || !okB {
		return 0, nil, nil, false
	}
	return bytes.Compare(restA[:bytesA], restB[:bytesB]), restA[bytesA:], restB[bytesB:], true
}

// takeLengthPrefixedRun reads an element count and converts it to a byte run,
// rejecting any count that does not fit in the bytes that follow it.
//
//nolint:gosec // G115: capacity is a non-negative int, and count is compared against it before the conversion.
func takeLengthPrefixedRun(value []byte, width int) (int, []byte, bool) {
	count, rest, ok := takeUvarint(value)
	if !ok {
		return 0, nil, false
	}
	capacity := len(rest) / width
	if count > uint64(capacity) {
		return 0, nil, false
	}
	return int(count) * width, rest, true
}

func takeByte(value []byte) (byte, []byte, bool) {
	if len(value) == 0 {
		return 0, nil, false
	}
	return value[0], value[1:], true
}

func takeUvarint(value []byte) (uint64, []byte, bool) {
	result, size := binary.Uvarint(value)
	if size <= 0 {
		return 0, nil, false
	}
	return result, value[size:], true
}

func requireConsumed(result int, restA, restB []byte, ok bool) (int, bool) {
	if !ok || len(restA) != 0 || len(restB) != 0 {
		return 0, false
	}
	return result, true
}
